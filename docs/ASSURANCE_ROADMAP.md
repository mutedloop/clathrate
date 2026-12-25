# Clathrate assurance roadmap and sprint tracker

**Next action:** All eight local sprints (`S1`–`S8`) are complete (`macOS ARM64`
audit-readiness baseline). Proceed to [Beyond the MacBook](#beyond-the-macbook)
external gates — resolve release blockers `RB-01` (`ENT-01`), `RB-02` (`COND-02`),
and `RB-03` (`VAULT-02`), execute native Linux/Windows/hypervisor/`RDSEED`/`RNDRRS`
qualification (`RB-04`), and commission independent cryptographic & side-channel
reviews (`RB-05`) using [`AUDIT_PACKAGE_S8.md`](./AUDIT_PACKAGE_S8.md).

The eight local sprints aim to make Clathrate ready for independent review.
Completing them does not establish production suitability, certify an entropy
source, or validate a cryptographic module. See the [security policy](../SECURITY.md)
for the current audit status.

## Progress

| Sprint | Local deliverable | Status | Evidence or blocker |
| --- | --- | --- | --- |
| [S1](#s1-verification-baseline) | Repeatable workspace baseline | Done | [`SECURITY_CLAIMS_REGISTER.md`](./SECURITY_CLAIMS_REGISTER.md), [S1 log](#progress-log) |
| [S2](#s2-cryptographic-conformance) | Independent reference comparisons | Done | [`CONFORMANCE_S2_REPORT.md`](./CONFORMANCE_S2_REPORT.md), [`cryptographic_conformance.rs`](../clathrate-core/tests/cryptographic_conformance.rs) |
| [S3](#s3-mathematical-correctness) | Checked invariants and bounds | Done | [`MATH_VERIFICATION_S3_REPORT.md`](./MATH_VERIFICATION_S3_REPORT.md), [`math_verification.rs`](../clathrate-core/tests/math_verification.rs), [`dyadic_float_verification.rs`](../clathrate-sys/tests/dyadic_float_verification.rs) |
| [S4](#s4-local-entropy-assessment) | Host-specific entropy report | Done | [`ENTROPY_ASSESSMENT_S4_REPORT.md`](./ENTROPY_ASSESSMENT_S4_REPORT.md), [`entropy_source_model.rs`](../clathrate-sys/tests/entropy_source_model.rs) |
| [S5](#s5-implementation-assurance) | Lifecycle, memory and ABI checks | Done | [`IMPLEMENTATION_ASSURANCE_S5_REPORT.md`](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md), [`lifecycle_and_concurrency.rs`](../clathrate-sys/tests/lifecycle_and_concurrency.rs), [`ffi_lifecycle_and_cpp_abi.rs`](../clathrate-ffi/tests/ffi_lifecycle_and_cpp_abi.rs) |
| [S6](#s6-statistical-regression) | Statistical regression reports | Done | [`STATISTICAL_REGRESSION_S6_REPORT.md`](./STATISTICAL_REGRESSION_S6_REPORT.md), [`statistical_regression_streams.rs`](../clathrate-core/tests/statistical_regression_streams.rs), [`s6_statistical_runner.py`](../tools/s6_statistical_runner.py) |
| [S7](#s7-performance-baseline) | Reproducible benchmarks | Done | [`PERFORMANCE_BASELINE_S7_REPORT.md`](./PERFORMANCE_BASELINE_S7_REPORT.md), [`rbg_vs_os.rs`](../clathrate-sys/benches/rbg_vs_os.rs), [`performance_and_footprint.rs`](../clathrate-sys/tests/performance_and_footprint.rs), [`s7_perf_runner.py`](../tools/s7_perf_runner.py) |
| [S8](#s8-audit-package) | Claims matrix and evidence index | Done | [`AUDIT_PACKAGE_S8.md`](./AUDIT_PACKAGE_S8.md), [`SECURITY_CLAIMS_REGISTER.md`](./SECURITY_CLAIMS_REGISTER.md), [`s8_audit_verifier.py`](../tools/s8_audit_verifier.py) (`RB-01`–`RB-05` external gates open) |

### How to update this tracker

1. Set the sprint to **In progress** when work starts or **Blocked** when it
   cannot continue. Put the next action or blocker in the table.
2. Check off work below only when evidence is available. Link the report, test,
   CI run or revision in the progress log. Record failures and skipped checks.
3. Mark **Done** only when the exit criterion is met. Reopen affected items when
   a change invalidates their evidence. Keep old entries for comparison.

Use one log entry per meaningful result, including unsuccessful runs:

```text
YYYY-MM-DD | S# | revision and local changes | host, OS, tool versions and profile
Command or procedure | result and evidence link | limitations | next action
```

Keep reports reproducible with public test inputs, tool versions and artifact
checksums. Never publish live seeds, generator state, keys or raw production
entropy. Report sensitive findings through the [private process](../SECURITY.md).

## Local sprints

Keep verification tools outside production dependencies. Defer new primitives,
sources, bindings and optimizations until the baseline is stable. Treat XDRBG-256
as the first production candidate and track the nonstandard SHAKE512-based
XDRBG-512 separately. Results for one variant do not qualify the other.

### S1 Verification baseline

- [x] Record the source revision or snapshot, local changes, Mac model, OS,
      architecture, Rust/C toolchains and lockfile checksum.
- [x] Compare workspace and standalone [C ABI smoke tests](../clathrate-ffi/tests/c_abi_smoke.rs).
      Resolve the discrepancy without skipping the C consumer.
- [x] Run the commands below twice, including once from a clean build directory.
      Record test counts and compare coverage with [CI](../.github/workflows/ci.yml).
- [x] Start a claims register from the [README](../README.md) and
      [mathematical notes](./PROOFS_AND_MATH.md). Define trust boundaries,
      supported environments, assumptions and non-goals before assessing claims.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --locked --release
cargo doc --workspace --locked --no-deps
```

**Exit:** Both runs pass without manual intervention, and the register identifies
which claims need local evidence, additional hardware or independent review.

### S2 Cryptographic conformance

- [x] Inventory [existing known-answer tests](../clathrate-core/src/lib.rs).
      Record sources, versions and provenance for FIPS 202 and XDRBG vectors.
- [x] Compare SHA3-512, SHAKE256 and both XDRBG variants against independent
      references where available. Identify any shared implementation lineage.
- [x] Cover initialization, reseeding, additional input, empty requests and
      lengths immediately below, at and above sponge and output chunk boundaries.

**Exit:** A repeatable comparison records byte-for-byte results in debug and
release, with no unexplained differences. Identify coverage gaps explicitly.

### S3 Mathematical correctness

- [x] Exhaustively check valid domain tags and reduced-width unbiased sampling.
- [x] Compare [health calculations](../clathrate-core/src/health.rs) with an
      independent high-precision reference, including rounding and limits.
- [x] Check entropy accounting, initialization, reseed bounds and error-state
      invariants. Start with property tests; evaluate Kani for bounded checks,
      Lean or Verus for proofs and TLA+ for lifecycle models where justified.

**Exit:** Each selected invariant has a repeatable check, documented domain and
assumptions. Label exhaustive checks, bounded results and sampled tests separately.

### S4 Local entropy assessment

- [x] Document the [source model](../clathrate-sys/src/sources.rs), including
      OS trust, optional hardware availability, timing noise and custom inputs.
      Distinguish assumed entropy credits from experimentally supported estimates.
- [x] Define an isolated, non-production measurement protocol for local raw noise.
      Record sample representation, environment, restart procedure and limitations.
- [x] Evaluate applicable SP 800-90B IID, non-IID and restart assessments using
      versioned tooling. Report uncertainty and justify any source-independence
      assumptions separately from health-test results.

**Exit:** A reproducible report limits conclusions to the measured configuration
and flags unsupported credits. Conditioned or DRBG output is not raw noise evidence.

### S5 Implementation assurance

- [x] Exercise initialization, error propagation, output clearing, reseeding,
      concurrent use and supported process lifecycle behaviour.
- [x] Record Miri coverage for compatible Rust paths and evaluate Loom for
      concurrency models. Distinguish simulated checks from native execution.
- [x] Verify C and C++ consumers, documented features, `no_std` and WASM builds.
      Map local checks to existing CI, including Linux sanitizer and Timecop jobs.

**Exit:** Publish a pass/fail/unsupported matrix by target and tool. No required
local check is failing. Cross-compilation is not runtime qualification.

### S6 Statistical regression

- [x] Predefine sample sizes, repetitions, interpretation rules and a time budget
      for each variant. Start with PractRand and TestU01 SmallCrush.
- [x] Schedule longer Crush, BigCrush and NIST STS runs as resources permit.
      Record all runs, anomalies and follow-up decisions, not just passing runs.

**Exit:** The agreed local battery is reproducible for both variants. Report
deferred runs separately. Statistical results do not prove unpredictability.

### S7 Performance baseline

- [x] Start from the [Criterion benchmarks](../clathrate-sys/benches/rbg_vs_os.rs)
      with `cargo bench -p clathrate-sys --bench rbg_vs_os -- --quick`.
- [x] Measure initialization, reseeding, prediction resistance, health monitoring,
      small-request latency, throughput, thread scaling and memory/binary footprint.
- [x] Record build settings, workload, comparison configurations, repeated
      measurements and uncertainty. Use full runs for published comparisons.

**Exit:** Another developer can reproduce the baseline and distinguish measured
costs from estimates. Performance results do not establish security strength.

### S8 Audit package

- [x] Complete the claims register using the fields below. Cover prediction and
      backtracking resistance, compromise recovery, clone handling, entropy,
      conditioning and classical versus quantum strength.
- [x] Map applicable requirements to FIPS 202, SP 800-90A/B/C, the XDRBG paper,
      ISO/IEC 18031 and AIS 20/31. Record editions, applicability and gaps.
      Separate primitive conformance from construction or module validation.
- [x] Index S1-S7 evidence by revision. Include build instructions, dependency
      and license inventory, checksums, unresolved questions and review scope.
- [x] Reproduce the package from a fresh checkout and document any external tools
      or hardware required to repeat individual checks.

| Claim ID | Variant/platform | Requirement and assumptions | Code | Evidence and limits | Disposition |
| --- | --- | --- | --- | --- | --- |
| ENT-01 | `CpuJitterSource` (`Mac15,6` & all OS targets) | `>= 500 mbit/u64` conditional physical min-entropy across restarts and scheduler states | [Sources](../clathrate-sys/src/sources.rs) | [S4 report](./ENTROPY_ASSESSMENT_S4_REPORT.md): history truncation, Background-QoS `H_r = 0.470 < 0.500`, debug sanity failure, `rotl(1) ^ delta` cancellation; full 18-claim table in [`SECURITY_CLAIMS_REGISTER.md`](./SECURITY_CLAIMS_REGISTER.md#3-complete-security-claims-register-s8) | Unverified (release blocker) |

**Exit:** Every claim is supported within a stated scope, qualified, withdrawn
or explicitly pending review. The evidence index identifies release blockers.

## Beyond the MacBook

These are proposed milestones, not dates or promises of certification. Local
sprint numbers describe work order, not release numbers.

| Candidate milestone | Gate |
| --- | --- |
| 0.2 | Security contract, claims register and initial standards mapping |
| 0.3 | Entropy assessment method and first host-specific results |
| 0.4 | Independent reference comparisons for the proposed release scope |
| 0.5 | Machine-checked invariants with explicit bounds and assumptions |
| 0.6 | Native platform qualification and additional hardware entropy evidence |
| 0.7 | Repeatable CI gates, reproducible builds, SBOM, signed artifacts and provenance |
| 0.9 | Feature freeze, evidence package and agreed external review scope |
| 1.0 RC | Independent design and implementation reviews, remediation and retesting |
| 1.0 | Publish scoped assurance results, supported profiles and maintenance policy |

Prioritize native Linux x86-64/ARM64, macOS ARM64 and Windows x86-64. Qualify
Windows ARM64 and FreeBSD separately. Treat WASM and bare metal as distinct
profiles. Test VM restoration on actual supported hypervisors; a local fork
test is not evidence of snapshot recovery.

Commission separate reviews of the cryptographic construction and implementation,
including entropy assumptions, platform integration, memory handling, side
channels and the FFI. Resolve and independently recheck material findings before
release. For regulated use, confirm the approved construction and FIPS 140-3
validation pathway with an accredited laboratory before committing to that track.

## Progress log

- **2026-12-18 | S1 | Initial local observation, not a reproducible baseline.**
  `cargo test --workspace --locked` passed 11 core and 2 FFI unit tests, then
  the C ABI smoke test failed to launch its nested Cargo build (OS error 2).
  The standalone smoke test passed with an explicit Cargo path; the workspace
  retry with that path still failed. `cargo test --locked -p clathrate-sys`
  passed 7 unit and 3 integration tests. Revision and toolchain metadata were
  not recorded. Next: capture the environment and compare both invocations.
- **2026-12-18 | S1 | Uncommitted initial `v0.1.0` workspace (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`) + [`c_abi_smoke.rs`](../clathrate-ffi/tests/c_abi_smoke.rs) fix | Apple M3 Pro (12 cores, 36 GiB RAM), macOS 27.2.1 (`26B131`, Darwin 27.2.0 `aarch64`), `rustc 1.100.1 (20ddd0171 2026-11-25)` / LLVM 23.1.5, `cargo 1.100.1`, Apple clang 21.0.0 (`clang-2100.5.3.3`), debug + release.**
  Diagnosed OS error 2 (`ENOENT`): pre-existing `target/` cached a workspace-unified
  `c_abi_smoke` binary with compile-time `env!("CARGO_MANIFEST_DIR")` pointing to
  earlier checkout path `<old-workspace>/clathrate-ffi`, and hardcoded
  `target/debug/libclathrate.a` even under `--release`. Updated [`c_abi_smoke.rs`](../clathrate-ffi/tests/c_abi_smoke.rs)
  to resolve runtime `CARGO_MANIFEST_DIR` and pass `--locked` + `--release` matching
  the active test profile. Ran `cargo clean` followed by two full passes of `fmt`,
  `clippy -D warnings`, `test --workspace --locked` (debug: 24/24 passed),
  `test --workspace --locked --release` (release: 24/24 passed, including C11 link
  against release `libclathrate.a`), and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-deps` (0 warnings).
  Recorded trust boundaries, CI coverage gaps, and claims register in
  [`SECURITY_CLAIMS_REGISTER.md`](./SECURITY_CLAIMS_REGISTER.md). Limitations:
  cross-targets (`thumbv7em-none-eabihf`, `wasm32-*`), Linux ASan, and Linux Valgrind
  Timecop not yet run locally. Next: execute S2 cryptographic conformance.
- **2026-12-18 | S2 | Uncommitted `v0.1.0` workspace + [`cryptographic_conformance.rs`](../clathrate-core/tests/cryptographic_conformance.rs) (no `Cargo.toml`/`Cargo.lock` dependency changes) | Apple M3 Pro (`aarch64-apple-darwin`), `rustc 1.100.1`, Python 3.15.3 / OpenSSL 4.1.1 (`1 Dec 2026`), debug + release.**
  Added 6 integration conformance tests (`official_nist_fips202_csrc_vectors`,
  `bit_level_fips202_spec_oracle_matches_all_three_sponges_at_boundaries`,
  `incremental_absorb_and_squeeze_chunking_invariance`,
  `xdrbg256_and_xdrbg512_full_lifecycle_and_boundary_conformance`,
  `xdrbg_multichunk_alpha_semantics_explicitly_characterized`, and
  `external_openssl_hashlib_differential_conformance`) and documented provenance,
  lineage independence, and interoperability findings in [`CONFORMANCE_S2_REPORT.md`](./CONFORMANCE_S2_REPORT.md).
  Result: 30/30 workspace tests pass in debug and 30/30 pass in release with
  byte-for-byte agreement across NIST CSRC vectors, a clean-room 3D bit-cube
  FIPS 202 §3.2 + `pad10*1` oracle (`Sha3_512`, `Shake256`, `Shake512`, `Xdrbg256`,
  `Xdrbg512`), and external OpenSSL 4.1.1 (`Sha3_512`, `Shake256`, `Xdrbg256`,
  `EntropyAccumulator`). Documented explicit multi-chunk `|dest| > MAX_CHUNK` +
  `|alpha| > 0` convention difference vs `leancrypto`/`CycloneCRYPTO` and lack of
  external OpenSSL `SHAKE512` primitive. Next: start S3 mathematical correctness.
- **2026-12-18 | S1, S2 | Validation audit of initial S1/S2 deliverables | Apple M3 Pro (`aarch64-apple-darwin`), `rustc 1.100.1`, Python 3.15.3 / OpenSSL 4.1.1, clean + warm targets.**
  Re-ran clean and warm gates (30/30 passing) and audited code against report claims.
  Reopened S1/S2 for remediation of 8 findings: (1) missing immutable workspace
  source-tree snapshot manifest; (2) `c_abi_smoke.rs` inferred build profile from
  `cfg!(debug_assertions)` rather than Cargo's actual profile directory; (3) `abort_bin`
  checked `!status.success()` rather than termination by `SIGABRT`; (4) silent pass
  in `external_openssl_hashlib_differential_conformance` when `python3` was absent
  (`PATH=/nonexistent`); (5) modulo stride aliasing in `cryptographic_conformance.rs`
  exercised only `71 B` (`Xdrbg256`) and `64, 87, 89 B` (`Xdrbg512`) of the documented
  `reseed` arrays; (6) overstated direct C-library interoperability and unsupported
  security conclusion on multi-chunk `|dest| > MAX_CHUNK` + `|alpha| > 0`; (7) unpinned
  upstream commit SHAs and NIST file SHA-256 digests; (8) overstated third-party
  independence of the in-repo 3D bit-cube specification model. Next: remediate all 8
  findings before starting S3.
- **2026-12-18 | S1, S2 | Workspace snapshot manifest SHA-256 `de06ba9c9e001d5c8c752467e2d47f3a439cea91b816fd3d9e25ffab807cb11e` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`) | Apple M3 Pro (`aarch64-apple-darwin`), macOS 27.2.1, `rustc 1.100.1`, Apple clang 21.0.0, Python 3.15.3 / OpenSSL 4.1.1 (`_hashlib`), clean + warm debug & release.**
  Remediated all S1 and S2 validation findings:
  1. Recorded deterministic 30-file workspace SHA-256 manifest (`de06ba9c...b11e`) in
     [`SECURITY_CLAIMS_REGISTER.md`](./SECURITY_CLAIMS_REGISTER.md).
  2. Updated [`c_abi_smoke.rs`](../clathrate-ffi/tests/c_abi_smoke.rs) to derive
     `--profile <dev|release|custom>` and optional `--target <triple>` directly from
     `current_exe()`'s Cargo directory layout, and verified `abort_bin` terminates
     specifically with `ExitStatusExt::signal() == Some(SIGABRT)` (`code() == None`).
  3. Updated [`cryptographic_conformance.rs`](../clathrate-core/tests/cryptographic_conformance.rs)
     (now 8 integration tests; **32/32** workspace tests total): `external_openssl_hashlib_differential_conformance`
     now fails closed when `python3`/OpenSSL `_hashlib` is missing (verified via negative
     `PATH=/nonexistent` check; explicit opt-out requires `CLATHRATE_SKIP_EXTERNAL_OPENSSL=1`),
     added pinned official NIST CAVS 19.0 `.rsp` + CSRC PDF vectors separated from
     FIPS 180-4 canonical strings, added full Cartesian `reseed` matrices (`11 x 13 = 143`
     `Xdrbg256` pairs; `10 x 11 = 110` `Xdrbg512` pairs; `11 x 8 = 88` OpenSSL `Xdrbg256`
     pairs) with separate length checks in the internal model, and reclassified the 3D
     bit-cube sponge as an in-repo specification model.
  4. Updated [`CONFORMANCE_S2_REPORT.md`](./CONFORMANCE_S2_REPORT.md) with pinned
     commit SHAs/file SHA-256s (`leancrypto @ ae226383...`, `CycloneCRYPTO @ 0c016628...`,
     NIST CSRC/CAVS 19.0 archives, ToSC 2024 PDF), distinguished measured execution from
     source inspection, and recorded multi-chunk non-empty `alpha` handling as an open
     external-audit item.
  Clean + warm verification passed (`fmt`, `clippy -D warnings`, `32/32` debug, `32/32`
  release, standalone C ABI smoke in debug & release, `rustdoc -D warnings`). Next:
  proceed to S3 mathematical correctness.
- **2026-12-18 | S1, S2 | Follow-up local audit | `aarch64-apple-darwin` | Snapshot `20b86ef8edd55c7b85d7bfa26610809119999ffd5e6f5d0953938aeb9be02a88`.**
  Closed the three follow-up findings. The C test now derives the artifact location
  from the executable and passes the target directory to the nested build. Verified
  `cargo test --locked -p clathrate-ffi --test c_abi_smoke --target-dir target/s1-review`,
  default debug/release, `CARGO_TARGET_DIR`, and an explicit native release target
  with a space in the path. The OpenSSL check passed with `PYTHONOPTIMIZE=2`;
  substituting either constructor under `python3 -OO` raised the expected error.
  Missing Python failed by default; the separate opt-out check printed the skip notice.
  Verified exact sets of 143, 110 and 88 reseed pairs and corrected the
  [probe inventory](./CONFORMANCE_S2_REPORT.md). Clean and warm runs each passed
  formatting, Clippy and rustdoc with warnings denied, and 32/32 tests in both
  debug and release without the opt-out. No production or dependency changes.
  S1 and S2 meet their local exits; external review items remain open.
- **2026-12-18 | S3 | Workspace snapshot manifest SHA-256 `907aef8a888d15f834d5699472c2b76f5b9afc4db56905cf7aa8354767da61ee` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`) | Apple M3 Pro (`aarch64-apple-darwin`), macOS 27.2.1, `rustc 1.100.1`, Python 3.15.3 (`Decimal` 160-digit + `PYTHONOPTIMIZE=2`), clean + warm debug & release.**
  Added `#![forbid(unsafe_code)]` verification suites [`math_verification.rs`](../clathrate-core/tests/math_verification.rs)
  (`7` tests) and [`dyadic_float_verification.rs`](../clathrate-sys/tests/dyadic_float_verification.rs)
  (`1` test; **40/40** workspace tests total) and published [`MATH_VERIFICATION_S3_REPORT.md`](./MATH_VERIFICATION_S3_REPORT.md):
  1. Exhaustively verified `xdrbg_encode_tag` bijection across `{0, 1, 2} x {0..=84}` (`255/255`),
     colliding-length suffix parseability, and `16,755,456` `u8 x u16` overlong rejections;
     recorded `domain >= 3` public precondition (`S3-F1`).
  2. Exhaustively verified reduced-width unsigned Lemire sampling (`w = 8`: `65,024` pairs;
     `w = 12`: `16,769,024` pairs; `0` modulo bias), production `sample_uniform_u32/u64`
     degenerate/worst-case/`MAX`/error contracts, `4! = 24` `try_shuffle` bijection, and
     production `ClathrateRng::f32_01` (`16,777,216` significands) + `f64_01` (endpoints +
     all `53` dyadic binades).
  3. Exhaustively verified `compute_rct_cutoff` (`4,096,000` pairs), pure-Rust `BigUint`
     exact dyadic APT cutoffs, `65,000` `u128` recurrence curves (peak `2^124.0014 < 2^128`),
     `pow2_neg_q38` `< 0.5` ULP rounding (`24,000/24,000`), and fail-closed 160-digit Python
     `180,000`-point APT sweep (`0` diffs across all Binary `1..=1,000`, NonBinary `e = 20`
     `1..=64,000`, and NonBinary `e = 50` `1..=24,802`; documented `h_mbit >= 24,803` `e = 50`
     plateau as `S3-F2`).
  4. Verified `XdrbgCore`, `Sp90bHealthMonitor`, and `EntropyAccumulator` via bounded + `2,000`-trace
     seeded property models and a canonical left-inverse framing parser; documented recovery-episode
     strike scoping (`S3-F3`) and `MonitoredSource::pull_healthy_batch` pre-health buffer behavior
     (`S3-F4`), and evaluated local availability/fit of `Kani`, `Lean`/`Verus`, and `TLA+`.
  Next: proceed to S4 local entropy assessment.
- **2026-12-18 | S3 re-audit | Snapshot `e686613acb36b345d182d7b1943f28acbaf3fbc5f54b8d1ba078d4607ae8ce9e`**
  - V1: Corrected the APT anchor calculation and added exact tail and monitor regressions.
    The configured exponent is not a guaranteed per-window false-alarm bound.
  - V2: Limited the 160-digit cutoff comparison to eight regimes (`180,000` of
    `4,160,000` configured triples); see [report §3.2](./MATH_VERIFICATION_S3_REPORT.md).
  - V3: Added test-only production Q38 and recurrence checks plus `2,000` seeded
    production conditioner comparisons. No production behavior or dependency changes.
  - **42/42** workspace tests passed in debug (`PYTHONOPTIMIZE=2`) and release;
    formatting, Clippy and rustdoc passed. S3 accepted within the revised scope.
    S3-F1 through S3-F4 remain documented qualifications, not remediated product changes.
- **2026-12-18 | S4 initial campaign (superseded; do not rely on its credit, mitigation or tool-pass claims) | Snapshot `48a0d90f75fe06381f57be1e37b77f6aa2e5f4c320d1170a21a89b8a8f7ff975`**
  - Documented the complete [`clathrate-sys`](../clathrate-sys/src/sources.rs) source model in
    [`ENTROPY_ASSESSMENT_S4_REPORT.md`](./ENTROPY_ASSESSMENT_S4_REPORT.md) and added `#![forbid(unsafe_code)]`
    regression + raw-noise exporter suite [`entropy_source_model.rs`](../clathrate-sys/tests/entropy_source_model.rs)
    (`4` tests; **46/46** workspace tests total), strictly separating platform CSPRNG trust
    (`OsEntropySource = 7,500 mbit/B`) and unavailable `RNDRRS` (`CpuHwRngSource = 4,000 mbit/u64`,
    absent on `Mac15,6`) from raw physical timing noise (`CpuJitterSource = 500 mbit/u64`).
  - Built unmodified official NIST `SP800-90B_EntropyAssessment` `v1.1.8` (`68ed165fd7a3eeef26b87a546ba23f338e82a3f3`)
    in an isolated `/tmp` prefix (passing `11/11` NIST `selftest` vectors, `max` float delta `3.21e-10` bits)
    and evaluated `50` `ea_non_iid` runs, `5` `ea_iid` track tests (all `5/5` rejected IID), and
    `15` `1,000 x 1,000` OS-process (cold + post-1,024 startup) and in-process `ea_restart` matrices
    on `Mac15,6` (`Apple M3 Pro`, `24 MHz` `mach_continuous_time`).
  - Recorded findings `S4-F1`–`S4-F5`: `mach_continuous_time` / `128 B` cache-line mismatch (`S4-F1`),
    `rotl(1) ^ delta` constant-delta collapse and E-core `{1, 2}`-tick adjacent bit cancellation
    narrowing E-core in-process restart headroom on `xor8` to `0.566735 b/u64` (`1.13x` above `0.500 b/u64`,
    `0.381738 b` on single-lane `lsb0`, vs `2.387 b/u64` `xor8` / `0.860 b/u64` `lsb0` on Default QoS) (`S4-F2`),
    online `RCT`/`APT` blindspot on deterministic `25`-state rational clock beating (`0` alarms vs
    `0.000000` `ea_non_iid` and `ea_restart` exit `255`) (`S4-F3`), single-host/ambient-load scope
    limits flagging `ENT-01` against unqualified cross-platform reliance (`S4-F4`), and `strict_hybrid`
    additive credit pooling pulling only `1` `CpuJitterSource` batch (`4,000 mbit`) when `OsEntropySource`
    is credited at `7,500 mbit/B` (`S4-F5`, mitigated today via `OsEntropySource::with_min_entropy_mbit(0)`).
  Next: proceed to S5 implementation assurance.
- **2026-12-18 | S4 re-audit | Snapshot `75d08e66a46c8c405d028e39ab67bec69603d4662638bc478b8a45908c3e5f53`**
  - **V1**: Classified `ENT-01` (`CpuJitterSource = 500 mbit/u64`) as *experimentally investigated,
    credit not established* (documented projected-history truncation, heuristic estimator limits,
    non-additivity of correlated subrounds, macOS `taskpolicy -b` scheduler-hint non-affinity,
    Background-QoS `exec_cold_lsb0` `H_r = 0.469563 < 0.500`, and `debug` `inproc_cold_lsb0`
    sanity failure `301 > 268` at single-stream `H_I`).
  - **V2**: Marked `COND-02` (`strict_hybrid` compromised-OS resistance) as *unverified / release
    blocker* (`ClathrateRbg` hardcodes `OsEntropySource::new()` at `7,500 mbit/B` with no API to
    replace/zero it, and low-level `0`-credit OS pairing enforces nominal accounting only without
    an established physical entropy rate).
  - **V3**: Added `sources::tests::deterministic_clocks_against_production_granularity_and_health_monitor`
    in [`sources.rs`](../clathrate-sys/src/sources.rs) (`#[cfg(test)]` only) and updated
    [`entropy_source_model.rs`](../clathrate-sys/tests/entropy_source_model.rs) proving both that
    a pure `{0, 1}` rational clock is rejected by `probe_timer_granularity` (`distinct_deltas = 1 < 4`)
    and that a single deterministic period-25 modulated clock passes *both* production
    `probe_timer_granularity` (`28 >= 4`) and production `CpuJitterSource` + `MonitoredSource` (`0` alarms).
  - **V4, V5 & V6**: Re-ran the entire campaign exclusively via the repository exporter (`63` `.bin`
    datasets with `63/63` self-tested FIPS 180-4 `SHA-256` digests in `capture_summary.json["sha256"]`)
    against unmodified NIST `SP800-90B_EntropyAssessment` `v1.1.8` (`68ed165fd7a3` + documented
    3-line single-thread `omp.h` stub; `selftest` `9/11` `< 1e-10` + `2/11` numerical warnings
    `1.86e-10..3.21e-10`), tabulated all `21/21` `ea_restart` runs in
    [`ENTROPY_ASSESSMENT_S4_REPORT.md`](./ENTROPY_ASSESSMENT_S4_REPORT.md), and preserved all binaries,
    datasets, and verbatim `.txt` logs in session `files/s4_audit_bundle/`. **47/47** workspace tests pass.
- **2026-12-18 | S4 R1-R3 | Snapshot `005bc23651fc14ecde406e45c3fcb66f087dbf8aa762470b701fd5bcaa916db2`**
  - Reconciled public claims with the [S4 report](./ENTROPY_ASSESSMENT_S4_REPORT.md).
    ENT-01 remains unestablished. COND-02 remains blocked; divergence is not a security proof.
  - Rejected invalid exporter options, incomplete reads and reused output directories.
    Checked a fresh 1,000-child export and all ten default dataset hashes.
  - [Replayed](../tools/s4_replay.py) all 73 assessments on preserved inputs. The same
    two restart evaluations failed (rows 10 and 20); six million-sample IID runs
    were intentionally partial. No new entropy qualification or production change.
  - Debug and release: **48/48** each. Formatting, Clippy and rustdoc passed.
    S4 complete for local assessment only; S5 remains next.
- **2026-12-18 | S5 | Snapshot `779acad51fc47d30271a0bd3bc5a0e5bb11cb3b942634023a9994a4d320f4f96` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`, untouched)**
  - Added [`lifecycle_and_concurrency.rs`](../clathrate-sys/tests/lifecycle_and_concurrency.rs) (`5` tests),
    [`ffi_lifecycle_and_cpp_abi.rs`](../clathrate-ffi/tests/ffi_lifecycle_and_cpp_abi.rs) (`2` tests), and
    a Miri-compatible FFI boundary unit test in [`clathrate-ffi/src/lib.rs`](../clathrate-ffi/src/lib.rs)
    (**56/56** workspace tests in `debug` and `release`, **54/54** under `--no-default-features`), and
    published [`IMPLEMENTATION_ASSURANCE_S5_REPORT.md`](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md) with the
    complete target/tool pass/fail/unsupported matrix (archived logs in session `files/s5_audit_bundle/`).
  - Verified native Rust `AddressSanitizer` (`38/38` tests on `aarch64-apple-darwin`), Miri (`15/15`
    archived tests in `miri_compatible_paths.log`, `16/16` total compatible tests under `miri 0.1.0` /
    `rustc 1.102.0-nightly`, recording `mlock` / `mach_continuous_time` /
    `wasip2` foreign-call boundaries), C++17 & C++20 `staticlib` and `cdylib` consumers (`16` macros + `23` signatures + RAII + `fork()` +
    `std::thread` + `SIGABRT`), and `-Zbuild-std` cross-checks on `thumbv7em-none-eabihf`, `wasm32-wasip2`,
    and `wasm32-unknown-unknown` (`wasm-js`, compile-only).
  - Recorded findings `S5-F1`–`S5-F5`: multi-threaded `fork()` without `exec()` is not quiesced by
    `pthread_atfork` (`S5-F1`), manual `clathrate.h` vs `cbindgen.toml` sync and missing Rust export for
    `CLATHRATE_MAX_ALPHA_BYTES` (`S5-F2`), sequential per-shard `global_reseed` semantics (`S5-F3`),
    `probe_timer_granularity` `dead_code` warning on `wasm32-unknown-unknown + wasm-js` (`S5-F4`), and
    `ci.yml` / `valgrind_timecop.c` scope gaps (`S5-F5`). Next: start S6 statistical regression.
- **2026-12-18 | S5 re-audit | Snapshot `6607c2ee782136a373700749e831802a14db735c70864972c6d668dda4b51479`**
  - Fixed unreachable concurrent reseeds, added real shard poisoning, propagated ABI
    features, required static consumer sanitizers and fixed strict browser lint.
    Recorded an intermediate strict-hybrid health rejection and tested null-handle behavior.
  - [Revised matrix](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md): 57/57 debug and release,
    55/55 standalone no-default, 39/39 Rust ASan, three strict cross checks. Original
    Miri evidence retained, not rerun. CI updated, not executed remotely.
  - Session `files/s5_audit_bundle/REAUDIT_SHA256SUMS.txt` SHA-256:
    `85f9b54c038885065d5ecba6a4087f87401b36932ac52cea9d19a14caa5c23c5`.
    S5 complete for local checks only. S4 release limitations still apply.
- **2026-12-18 | S6 | Snapshot `e90eac9318dc157ba760eb833b572f18ca6b1658b3eb5b6486b54f3dbbba35d2` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`, untouched)**
  - Pre-registered `PREDEFINED_PROTOCOL.json` (`8649445f...b33a`), built unmodified PractRand `0.94`,
    TestU01 `1.2.3`, and NIST SP 800-22 rev1a (`sts-2.1.2`) on `aarch64-apple-darwin`, qualified
    positive (`ChaCha20`) and negative (`neg_lcg16`) controls, and added `#![forbid(unsafe_code)]`
    stream emitter [`statistical_regression_streams.rs`](../clathrate-core/tests/statistical_regression_streams.rs)
    (`3` tests; **60/60** workspace tests, **58/58** no-default) plus [`s6_statistical_runner.py`](../tools/s6_statistical_runner.py).
  - Preserved aborted `campaign_v1` (`neg_lcg16` `rabbit` premature-EOF abort at `16 MiB` before any
    `clathrate` stream ran) and completed `campaign_v2` (`43` primary runs in `556.66 s` + `2` automatic
    sequential NIST STS follow-ups = `750.36 s` total; `SHA256SUMS.txt` `7a73f6cc...a5e3`), tracked
    separately in [`STATISTICAL_REGRESSION_S6_REPORT.md`](./STATISTICAL_REGRESSION_S6_REPORT.md):
    * `Xdrbg256`: `28 GiB` PractRand (`0` `FAIL` / `suspicious`+, `7` informational `unusual`), `12/12`
      TestU01 `SmallCrush`/`Rabbit`/`Alphabit` (`0` outliers outside `[0.001, 0.999]`), and `5` NIST STS
      runs (`bulk_rep1` Row `94` `NonOverlappingTemplate #86` `95/100 *` did not reproduce in
      `followup_rep3` `98/100` or `followup_rep4` `99/100`; `0` $P_T < 0.0001$ failures).
    * `Xdrbg512` (non-FIPS track): `28 GiB` PractRand (`0` `FAIL` / `suspicious`+, `5` informational
      `unusual`), `12/12` TestU01 (`0` outliers), and `3/3` NIST STS (`0/564` flagged rows).
  - Reported `Crush`, `BigCrush`, `PractRand >= 256 GiB`, and `NIST STS m = 1,000` separately as
    deferred soak runs (`--extended`). Statistical uniformity does not prove unpredictability; `ENT-01`
    and `COND-02` remain unresolved. Next: start S7 performance baseline.
- **2026-12-19 | S6 validation audit | Snapshot `e90eac9318dc157ba760eb833b572f18ca6b1658b3eb5b6486b54f3dbbba35d2`**
  - Independent audit corroborated all archived `campaign_v2` statistical observations (`28 GiB`
    PractRand, `284` TestU01 p-values/variant, `1,504` NIST STS rows, `238/238` bundle hashes, `38/38`
    snapshot hashes), and reopened S6 for 6 assurance/protocol findings (`S6-V1`–`S6-V6`):
    1. `S6-V1` (High): `--verify-existing` checked discovered globs rather than enforcing the complete
       `43`-run + mandatory-control + required-follow-up inventory.
    2. `S6-V2` (High): `PREDEFINED_PROTOCOL.json` wrote `Sha3_512(ASCII_LABEL || le32(block_idx))`
       whereas `derive_public_seed` hashed `"CLATHRATE-S6-KDF-v1:" || le64(|label|) || label || le64(epoch) || le32(idx)`.
    3. `S6-V3` (Medium): Execution vs `--verify-existing` follow-up logic diverged on PractRand/TestU01
       anomalies and needed an explicit finite 1-tier stopping rule for unrelated follow-up STS flags.
    4. `S6-V4` (Medium): TestU01/PractRand/NIST STS parsers did not enforce unique contiguous p-value
       indices, generator/battery headers, exact 188-row STS family ordering/sample counts, or
       independent numerical threshold recomputation.
    5. `S6-V5` (Low): Report cited `64` bundle artifacts instead of `238` and stated no `clathrate`
       streams were generated in `campaign_v1` (the `64 KiB` FIFO/file prefix check ran before the
       negative-control abort; zero `clathrate` battery runs executed).
    6. `S6-V6` (Low): `PREDEFINED_PROTOCOL.json` specified a single `600 s` budget without separating
       primary vs follow-up wall-clock budgets.
  - Next: preserve `PREDEFINED_PROTOCOL.json` and `campaign_v1`/`campaign_v2` untouched, pre-register
    `PREDEFINED_PROTOCOL_V2.json` on unseen `v2` streams, harden [`s6_statistical_runner.py`](../tools/s6_statistical_runner.py)
    with negative regression tests, and execute fresh `campaign_v3`.
- **2026-12-19 | S6 remediation | Snapshot `7233f9e29b27a282423494b68ff6ca2efbb57180bc16a2857cf0cd3e1096d2ff` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`, untouched)**
  - Preserved all `238` original bundle files (`PREDEFINED_PROTOCOL.json` `8649445f...b33a`,
    `campaign_v1`, `campaign_v2`) byte-for-byte untouched, registered `PREDEFINED_PROTOCOL_V2.json`
    (`67f9e5672230e189d814fe3a4d0c53a9dcbba4b574667ae86376a47c406456a0`) on disjoint `v2` domain/labels
    prior to generating any `v2` stream (`S6-V2`), and separated primary (`660 s`) vs total (`960 s`)
    wall-clock budgets (`S6-V6`).
  - Unified campaign execution and `--verify-existing` onto a single complete-inventory & finite 1-tier
    2-seed confirmation verifier (`S6-V1`, `S6-V3`), hardened PractRand/TestU01/NIST STS parsers with
    contiguous index, generator/battery header, 188-row family/sample-count, and independent numerical
    threshold/chi-square checks (`S6-V4`), and added `s6_runner_verifier_and_protocol_v2_regressions`
    (`15` negative/positive verifier regressions + OpenSSL `SHAKE256` KDF cross-check; **61/61** debug
    & release tests, **59/59** no-default).
  - Executed fresh `campaign_v3` under `S6-v2.0` (`--protocol v2 --enforce-budget`): **`43/43`** primary
    runs in **`553.46 s <= 660 s`** + **`14`** follow-up runs (`7` confirmation pairs across TestU01 &
    NIST STS, **`0` reproduced anomalies**) in `221.49 s` = **`774.95 s <= 960 s`** total; updated
    [`STATISTICAL_REGRESSION_S6_REPORT.md`](./STATISTICAL_REGRESSION_S6_REPORT.md) with exact `315`-file
    bundle breakdown (`SHA256SUMS.txt` `5b988e4d...23e5`) (`S6-V5`). Next: start S7 performance baseline.
- **2026-12-19 | S6 R1-R3 re-audit remediation | Snapshot `51eaac3ee9b1e50959a3873d227614632f65cf99e4c9a0e4cd28c7acfb746cd3` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`, untouched)**
  - Closed the three remaining verifier assurance findings (`R1`–`R3`) in
    [`s6_statistical_runner.py`](../tools/s6_statistical_runner.py) without modifying any of the `315`
    preserved files in `files/s6_audit_bundle/SHA256SUMS.txt` (`5b988e4d...23e5`):
    1. `R1`: Enforced unique canonical run keys, exact `runs.jsonl == records + followups` equality, and
       field-for-field reconciliation of all `43` primary + `N` follow-up JSON/JSONL records against
       re-parsed raw battery logs.
    2. `R2`: Enforced registered TestU01 `Number of bits:` headers (`33,554,432` for `Rabbit`,
       `67,108,864` for `Alphabit`), exact ordered canonical subtest name lists across `SmallCrush`
       (`15`), `Rabbit` (`39`), and `Alphabit` (`17`), and non-empty authentic `sts_assess` `stdout`
       markers across all NIST STS runs.
    3. `R3`: Enforced hardcoded `660.0 s` / `960.0 s` budget constants (rejecting tampered limits in
       `campaign_summary.json`), positive finite durations, critical-path timing bounds, and
       `|(primary_elapsed_s + followup_elapsed_s) - total_elapsed_s| <= 0.05 s`.
  - Expanded `--self-test` (`s6_runner_verifier_and_protocol_v2_regressions`) to `24` negative/positive
    regressions (`8/8` re-audit CLI tamper cases rejected fail-closed; **61/61** debug & release tests,
    **59/59** no-default), and re-verified both untouched `campaign_v3` (`--protocol v2 --enforce-budget`)
    and `campaign_v2` (`--protocol v1`). S6 complete for local empirical uniformity checks; S7 next.
- **2026-12-19 | S6 R4-R6 final verifier hardening | Snapshot `9ae82ee437472da0e70a78a3810c139845523b4d9dae12e82f34b94e5b14a741` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`, untouched)**
  - Closed the three final verifier edge cases (`R4`–`R6`) in
    [`s6_statistical_runner.py`](../tools/s6_statistical_runner.py) and
    [`statistical_regression_streams.rs`](../clathrate-core/tests/statistical_regression_streams.rs)
    (`python3 -BOO` so `tools/__pycache__` is never emitted), keeping all `315` bundle files in
    `files/s6_audit_bundle/SHA256SUMS.txt` (`5b988e4d...23e5`) untouched:
    1. `R4`: Enforced single unambiguous TestU01 `Summary results`, `Generator:`, `Number of statistics:`,
       `Number of bits:`, and `MACHINE_PVAL_SUMMARY` headers (rejecting duplicate/contradictory bit counts).
    2. `R5`: Enforced recursive type-strict JSON/JSONL comparison (`_assert_json_type_strict_equal`) so
       `bool`, `int`, and `float` (`true` vs `1` vs `1.0`) never alias.
    3. `R6`: Included sequential follow-up durations in the historical `v1` (`campaign_v2`) minimum
       elapsed-time floor (`prim_critical_floor + sum(followup.elapsed_s)`).
  - Expanded `--self-test` to `27` negative/positive regressions (`11/11` CLI tamper cases rejected
    fail-closed; **61/61** debug & release tests, **59/59** no-default) and replayed both untouched
    `campaign_v3` and `campaign_v2`. S6 complete; S7 next.
- **2026-12-19 | S7 | Snapshot `2d6dcb0de78c201b62a4f3c4863d97daf8de57675fba0a3bafbd7bdab82e9e3f` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`, untouched)**
  - Captured initial unmodified `--quick` smoke check (`00_initial_unmodified_quick.txt`), expanded
    `#![forbid(unsafe_code)]` [`rbg_vs_os.rs`](../clathrate-sys/benches/rbg_vs_os.rs) to `96` Criterion
    benchmarks across `9` groups (`primitive_sponges_64k`, `pqc_seed_and_bulk_generation`,
    `bulk_64k_and_1mib`, `lifecycle_init_reseed_pr`, `health_and_conditioning`,
    `health_and_conditioning_ops`, `multithreaded_8t_ml_kem_64b`, `thread_scaling_persistent_64b` across
    `1..12` barrier-synchronized threads, and `typed_rng_helpers`), and added
    [`performance_and_footprint.rs`](../clathrate-sys/tests/performance_and_footprint.rs) (`3` tests;
    **64/64** debug & release tests, **62/62** no-default) plus [`s7_perf_runner.py`](../tools/s7_perf_runner.py)
    (`11` negative/positive verifier regressions rejecting `--quick` spoofing, CI inversions, OLS slope
    tampering, and `bool`/`int` aliasing).
  - Preserved partial `campaign_v1` (`2,308` files; completed 3 Criterion runs and stopped at Cargo 1.100
    `.rlib` path lookup before `--message-format=json` resolution) and completed uninterrupted
    `campaign_v2` (`2,310` files, `610.85 s` across `3` independent full Criterion runs = `288` non-`--quick`
    series; `4,620`-file bundle `SHA256SUMS.txt` `e6a480bd...12d7`), documented in
    [`PERFORMANCE_BASELINE_S7_REPORT.md`](./PERFORMANCE_BASELINE_S7_REPORT.md) and reconciled in
    [`README.md`](../README.md):
    * Small/bulk & C11 ABI (`Mac15,6` M3 Pro): `GlobalClathrateRbg` `340.56 ns` (`32 B`) / `354.23 ns`
      (`64 B`, C11 `clathrate_fill` `353.56 ns`, `2.37x` vs `getentropy` `840.86 ns`); `ClathrateRbg256`
      `1 MiB` `449.77 MiB/s` steady (`449.08 MiB/s` with `64 MiB` auto-reseed; overlapping run ranges);
      non-FIPS `ClathrateRbg512` `1,108.65 ns` (`64 B`) / `201.21 MiB/s` (`1 MiB`).
    * Lifecycle & health: `1.567 ms` cold init (`1,024` OS + `1,024` jitter startup gate), `17.70 µs`
      `new_lazy`, `15.15 µs` (`256`) / `17.95 µs` (`512`) warm reseed, `16.04 µs` `generate_pr(64 B)`,
      `2.79 ns/B` (`U8`) & `2.48 ns/u64` (`U64`) online `RCT+APT`.
    * Persistent thread scaling (`64 B`): `4`-shard pool peaks at `664.75 MiB/s` (`4T`, `13.5x` vs
      `49.10 MiB/s` single-mutex), `409.79 MiB/s` (`8T`), `316.83 MiB/s` (`12T`); per-thread handles
      reach `1,187.38 MiB/s` (`1.16 GiB/s` at `12T`).
    * Footprint: `#![no_std]` `clathrate-core` `.o` `__text` = `19,116 B` (`opt-3`) / `8,504 B` (`8.30 KiB`
      `opt-z, panic=abort`); stripped `libclathrate.dylib` = `393.8 KiB` (`345.5 KiB` LTO+`opt-z`);
      `16,384 B` `mlock` page + `4,096 B` jitter heap (`21,504 B` measured Mach RSS/handle across `64`
      live handles). Performance results do not establish security strength; `ENT-01` and `COND-02`
      remain open. Next: start S8 audit package.
- **2026-12-19 | S7 validation audit | Snapshot `2d6dcb0de78c201b62a4f3c4863d97daf8de57675fba0a3bafbd7bdab82e9e3f`**
  - Independent audit corroborated all `288` archived Criterion series, recomputed statistical point
    estimates and throughputs, `4,620/4,620` bundle hashes, and `40/40` workspace hashes, and reopened
    S7 for 6 assurance/methodology/documentation findings (`S7-V1`–`S7-V6`):
    1. `S7-V1` (High): `--verify-existing` checked `cargo_lock_sha256` format instead of matching live
       `Cargo.lock`, checked only the final stdout line instead of all `96` `: Analyzing` lines, did not
       enforce `sample.json`-derived per-run elapsed-time floors, and did not verify `slope`
       `confidence_level == 0.95`.
    2. `S7-V2` (Medium): Verifier did not independently enforce Mach RSS delta/per-handle division,
       `0 <= locked_instances <= instances`, `iterations_per_trial == 200000`, `min <= median <= max`
       consistency, or C11 dead-stripped consumer delta arithmetic.
    3. `S7-V3` (Medium): `PersistentBarrierPool` could deadlock at `end_barrier` if a worker panicked
       before reaching the barrier and discarded worker join errors on `Drop`.
    4. `S7-V4` (Medium): Report described all series as linear (`255` `Linear-60`, `9` `Linear-30`, and
       `24` `Flat-60` in actual raw data) and needed explicit qualification of `Shake256_squeeze_64k`'s
       `11.53%` inter-run `CoV`.
    5. `S7-V5` (Medium): Comparative conclusions needed narrower wording (overlapping `1 MiB` run
       ranges, separate C vs Rust process timing, contention not isolated as sole cause above `4`
       threads) and equivalent `ClathrateRbgConfig::default()` reseeding across multi-threaded runs.
    6. `S7-V6` (Low): `9` benchmark groups (not `8`), exact binary unit conversions (`1,187.38 MiB/s = 1.16 GiB/s`,
       `403,248 B = 393.8 KiB`, `353,792 B = 345.5 KiB`), `size_of` Rust layouts vs peak stack usage,
       Mach-O `.o` sections vs MCU Flash/ROM, and `4 x 16 KiB` calculated global vault pages.
  - Next: remediate `S7-V1`–`S7-V6`, add negative regression tests for all 8 audit cases + worker panic
    propagation, re-verify untouched `campaign_v2`, and execute 3 full runs of concurrency benchmarks
    with equivalent `ClathrateRbgConfig::default()` reseeding.
- **2026-12-19 | S7 remediation | Snapshot `5a00fa7ed99b5433e19c5ffb037432df82ee3fed6ba81e722ef8c961a26200ca` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`, untouched)**
  - Closed all 6 S7 audit findings (`S7-V1`–`S7-V6`) while preserving all `4,620` original bundle files
    (`campaign_v1` and `campaign_v2`) byte-for-byte untouched:
    1. `S7-V1` & `S7-V2`: Hardened [`s7_perf_runner.py`](../tools/s7_perf_runner.py) to enforce live
       `Cargo.lock` SHA-256 matching, all `96` (`23` for concurrency supplement) `: Analyzing` stdout
       lines, `sample.json`-derived per-run elapsed-time floors, `slope` `95%` confidence levels, and
       independent Mach RSS, locked-vault (`0..=32`), C11 iteration (`200,000`), `min <= median <= max`,
       and C11 consumer size-delta arithmetic; expanded `--self-test` to `20` negative/positive
       regressions (`8/8` audit tamper cases rejected fail-closed).
    2. `S7-V3`: Made `PersistentBarrierPool` in [`rbg_vs_os.rs`](../clathrate-sys/benches/rbg_vs_os.rs)
       panic-safe (`catch_unwind` before `end_barrier.wait()` + checked `JoinHandle::join()` on `Drop`)
       and added `persistent_barrier_pool_panic_and_join_self_test` (`65/65` debug & release tests,
       `63/63` no-default).
    3. `S7-V5`: Configured all RBG concurrency benchmarks on `ClathrateRbgConfig::default()` and ran
       `3` full Criterion runs (`concurrency_default_reseed_v1`, `23 x 3 = 69` series in `163.06 s`;
       `5,176`-file bundle `SHA256SUMS.txt` `810a5c2b...8a3e`): `4`-shard pool = `664.35 MiB/s` (`4T`),
       `409.84 MiB/s` (`8T`), `316.39 MiB/s` (`12T`); per-thread = `1,172.61 MiB/s` (`1.15 GiB/s` at `12T`).
    4. `S7-V4` & `S7-V6`: Documented exact `Linear` (`255`x`60`, `9`x`30`) vs `Flat` (`24`x`60`) counts,
       `Shake256_squeeze_64k` `11.53%` inter-run `CoV`, narrowed comparative prose, `9` groups, exact
       binary units (`1.15`/`1.16 GiB/s`, `393.8 KiB`, `345.5 KiB`), `size_of` layouts vs stack, and
       Mach-O `.o` sections vs MCU Flash/ROM across [`PERFORMANCE_BASELINE_S7_REPORT.md`](./PERFORMANCE_BASELINE_S7_REPORT.md)
       and [`README.md`](../README.md). Next: start S8 audit package.
- **2026-12-19 | S7 R1-R4 re-validation remediation & final sign-off | Snapshot `9df5196e6f9b158c09f37c4392c7d1b056107f81a43867f6236c28f7a0c271e6` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`, untouched)**
  - Closed the four remaining S7 re-validation findings (`S7-R1`–`S7-R4`) while keeping all `5,176`
    preserved bundle files in `files/s7_audit_bundle/SHA256SUMS.txt` (`810a5c2b...8a3e`, including all
    `4,620` historical files) byte-for-byte untouched:
    1. `S7-R1`: Enforced complete per-benchmark Criterion stdout blocks (`Warming up for 500.00 ms`,
       `Collecting <N> samples`, `Analyzing`, `time: [...]`, and `thrpt: [...]` presence/absence) in
       [`s7_perf_runner.py`](../tools/s7_perf_runner.py), rejecting `: Analyzing`-only stripped logs.
    2. `S7-R2`: Enforced both `sample.json`+warmup lower bounds (`sample_s + 0.50s * N`) and `1,800 s`
       subprocess timeout / `4x + 60 s` plausibility upper ceilings on `run_elapsed_seconds` (plus
       `sum_runs + 600 s` upper ceiling on `total_elapsed_seconds`).
    3. `S7-R3`: Enforced strict JSON parsing and exact analytical quartile-fence recomputation
       (`[Q1 - 3*IQR, Q1 - 1.5*IQR, Q3 + 1.5*IQR, Q3 + 3*IQR]`) on every `tukey.json` against
       `sample.json`, rejecting co-tampered malformed or forged `tukey.json` copies.
    4. `S7-R4`: Corrected the `4`-thread `single_mutex_ClathrateRbg256` cell in
       [`PERFORMANCE_BASELINE_S7_REPORT.md`](./PERFORMANCE_BASELINE_S7_REPORT.md) (`Linear`, not `Flat`)
       and narrowed the steady-vs-default-reseed comparison (`-2.40%` at `8T` `per_thread` to `+1.41%`
       at `1T`, separate non-interleaved campaigns).
  - Expanded `--self-test` to `24` negative/positive regressions (**65/65** debug & release tests,
    **63/63** no-default, `96/96` bench smoke checks, `4/4` CLI `R1`–`R3` tamper cases rejected
    fail-closed, `357/357` series verified). S7 signed off; S8 audit package next.
- **2026-12-19 | S8 | Snapshot `dec439c9a7db3a1df7fd29dc2f759ee26868d2a49fa466b94df9ff424aaa81ed` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`, untouched) | Apple M3 Pro (`Mac15,6`, `aarch64-apple-darwin`), macOS 27.2.1, `rustc 1.100.1`, Apple clang 21.0.0, Python 3.15.3 / OpenSSL 4.1.1.**
  - Reconciled public documentation ([`README.md`](../README.md), [`SECURITY.md`](../SECURITY.md),
    [`clathrate-core/README.md`](../clathrate-core/README.md), [`clathrate-sys/README.md`](../clathrate-sys/README.md),
    and [`PROOFS_AND_MATH.md`](./PROOFS_AND_MATH.md)) with verified S1–S7 bounds: corrected the
    published ToSC 2024 title (*"XDRBG: A Proposed Deterministic Random Bit Generator Based on Any
    XOF"*, pp. 5–34), separated NIST Category 5 (`256`-bit classical / `128`-bit Grover at `256`-bit
    reseed entropy on `Xdrbg256`) from `256`-bit Grover query security (`Xdrbg512` non-FIPS `SHAKE512`),
    distinguished 1-block `SHA3-512` (`64 B` `Xdrbg256`) from 2-block counter mode (`128 B` `Xdrbg512`),
    and replaced unconditional single-point-of-failure / constant-time wording with scoped statements.
  - Completed the 18-claim register (`PRIM-01`..`ABI-01`) in [`SECURITY_CLAIMS_REGISTER.md`](./SECURITY_CLAIMS_REGISTER.md)
    using the 6-column S8 schema (`3` `Supported (scoped)`, `9` `Qualified`, `3` `Pending external review`,
    `2` `Unverified (release blocker)`, `1` `Withdrawn (release blocker)`), covering backtracking vs
    prediction resistance, compromise recovery, process `fork()` vs VM snapshot cloning, entropy,
    conditioning, side channels, unbiased RNG, C ABI, and classical vs quantum strength.
  - Published [`AUDIT_PACKAGE_S8.md`](./AUDIT_PACKAGE_S8.md) and [`tools/s8_audit_verifier.py`](../tools/s8_audit_verifier.py)
    (`14` negative/positive self-tests): mapped `NIST FIPS 202` (Aug 2015), `NIST SP 800-90A Rev. 1`
    (Jun 2015), `NIST SP 800-90B` (Jan 2018), `NIST SP 800-90C` (Sep 2025; `IR 8446` Jan 2026),
    `IACR ToSC 2024(1)` (pp. 5–34), `ISO/IEC 18031:2025` (Ed. 3, Feb 2025; high-level conceptual
    mapping), and `BSI AIS 20/31` (v3.0, Sep 2024; `DRG.3` core vs `DRT.1` OS-seeded operation);
    indexed all S1–S8 reports and `s4`–`s8` session bundles (`8` bundle digests verified); and
    inventoried all `66/66` `Cargo.lock` packages with full crates.io SHA-256s and SPDX licenses.
  - Reproduced the complete `50`-file repository export in an isolated fresh temporary directory
    with a cold `CARGO_TARGET_DIR` (`211.25 s` across `10` steps: S8 verifier + 14 self-tests,
    `fmt --check`, `clippy --all-targets -D warnings`, `rustdoc -D warnings`, **65/65** debug
    `PYTHONOPTIMIZE=2`, **65/65** release, **63/63** no-default-features, **96/96** bench smoke,
    and release FFI staticlib/dylib build), archived in `files/s8_audit_bundle/SHA256SUMS.txt`
    (`f3385ce2547ccd46ca3d8554674cd32efbefee7ed19295364255794b618c7d47`).
  - Local S1–S8 assurance roadmap complete. Production release remains gated on external blockers
    `RB-01` (`ENT-01`), `RB-02` (`COND-02`), `RB-03` (`VAULT-02`), multi-OS/silicon execution
    (`RB-04`), and independent third-party cryptographic & side-channel review (`RB-05`).
- **2026-12-19 | S8 validation audit | Snapshot `dec439c9a7db3a1df7fd29dc2f759ee26868d2a49fa466b94df9ff424aaa81ed`**
  - Independent audit corroborated `41/41` workspace SHA-256s, `6/6` S2–S7 report checksums, `18/18`
    security claims, `66/66` dependency versions/checksums, `10/10` session bundle digests, and
    archived clean-export test counts (`65/65` debug, `65/65` release, `63/63` no-default, `96/96`
    bench smoke), and reopened S8 for 6 findings (`S8-V1`–`S8-V6`) and 7 negative verifier bypasses:
    1. `S8-V1` (High): Bundle verifier accepted incomplete S4 summaries without raw `.bin`/log trees,
       treated `s8_audit_bundle` as optional, and followed historical absolute paths outside the
       target bundle directory.
    2. `S8-V2` (High): Verifier accepted removing the 5-row `RB-01`–`RB-05` release-blocker table,
       replacing `NIST FIPS 202` with empty cells, and changing `COND-02` to
       `Qualified (not a release blocker)`.
    3. `S8-V3` (Medium): Evidence index had a 62-char typo in S1's initial digest, an abbreviated
       placeholder (`6507e4e8...` instead of `005bc236...`) for S4, and omitted S5's final snapshot
       (`6607c2ee...`).
    4. `S8-V4` (Medium): `rustversion 1.0.23` (`wasm-bindgen` build-dep) was labeled `dev-only`
       instead of `runtime (opt wasm-js / build)` (`3 + 6 + 11 + 46 = 66`), SBOM roles were not
       checked against Cargo's full non-dev (`normal` + `build`) graph, missing `cargo` silently
       skipped metadata checks, and legal wording overstated "zero copyleft obligations".
    5. `S8-V5` (Medium): SP 800-90A row described core default as `2^48` calls instead of `2^20`
       (`DEFAULT_MAX_GENERATE_CALLS = 1 << 20`), README diagram labeled the full conditioner as
       vetted, `PROOFS_AND_MATH.md` wrote "achieved by" instead of model targets, and BSI AIS 20/31
       prose overstated `DRG.3` structural satisfaction.
    6. `S8-V6` (Low): Markdown link parser stripped backtick link labels (`222` `[`code`](path)`
       links skipped), repo has `15` `.md` files (not `14`), `clean_checkout_summary.json` recorded
       `211.83 s` (not `211.25 s`), S8 log wrote `8` bundle digests instead of `10`, and S8 used a
       source export rather than an actual `git clone` checkout.
  - Next: remediate `S8-V1`–`S8-V6`, add regression tests for all 7 newly demonstrated verifier
    failures, preserve existing `s4`–`s8_audit_bundle` unchanged, and archive a fresh `git clone`
    reproduction in `files/s8_audit_bundle_v2/`.
- **2026-12-19 | S8 remediation | Snapshot `10a57529bdfd16dcac71da7cf65ca3aa5394468604e21811c966db475d6aefab` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`, untouched)**
  - Closed all 6 S8 audit findings (`S8-V1`–`S8-V6`) while preserving `s4_audit_bundle`,
    `s5_audit_bundle`, `s6_audit_bundle`, `s7_audit_bundle`, and `s8_audit_bundle` (`f3385ce2...`)
    byte-for-byte untouched:
    1. `S8-V1`: Hardened [`s8_audit_verifier.py`](../tools/s8_audit_verifier.py) to resolve all
       manifest paths strictly inside each target bundle directory (rejecting host absolute-path
       escapes and parent traversals), enforce complete file inventories across `s4` (`221` files +
       `63` `.bin` SHA-256s + `221`-file tree digest `2e1d4745...`), `s5` (`8` files), `s6` (`316`
       files), `s7` (`5,177` files), mandatory `s8_audit_bundle` (`3` files, `211.83 s`), and
       mandatory `s8_audit_bundle_v2` (`3` files, `208.17 s` `git clone` run; `12/12` bundle digests
       verified).
    2. `S8-V2`: Enforced the 5-row `RB-01`–`RB-05` release-blocker table, exact blocker disposition
       prefixes (`Withdrawn (release blocker` on `COND-02`, `Unverified (release blocker` on `ENT-01`
       & `VAULT-02`, forbidding `"not a release blocker"`), non-empty 6-column standards rows, and
       mandatory code/report links in every claim and standards row.
    3. `S8-V3`: Corrected `S1`, `S4` (`005bc236...`), and `S5` (`6607c2ee...`) historical snapshots
       in [`AUDIT_PACKAGE_S8.md`](./AUDIT_PACKAGE_S8.md) and added automated cross-checking against
       this progress log.
    4. `S8-V4`: Reclassified `rustversion 1.0.23` (`wasm-bindgen` build-dep) under
       `runtime (opt wasm-js / build)` (`3 + 6 + 11 + 46 = 66`), enforced exact role & SPDX license
       matching against fail-closed `cargo metadata` (`normal` + `build` edges; missing `cargo` in
       `PATH` now fails closed unless `CLATHRATE_SKIP_CARGO_METADATA_S8=1`), and replaced legal
       conclusions with factual crate metadata reporting.
    5. `S8-V5`: Corrected SP 800-90A core default (`DEFAULT_MAX_GENERATE_CALLS = 2^20`), updated the
       [`README.md`](../README.md) conditioner diagram node, replaced `"achieved by"` with ideal-XOF
       model targets in [`PROOFS_AND_MATH.md`](./PROOFS_AND_MATH.md), and qualified BSI AIS 20/31 as
       a conceptual comparison only.
    6. `S8-V6` & fresh `git clone` reproduction: Fixed `_iter_markdown_link_targets` to verify all
       `331` links/anchors (including `222+` `[`code`](path)` labels) across all `15` `.md` files,
       corrected `211.83 s`, expanded `--self-test` to `24` regressions (`7/7` audit CLI bypasses
       rejected fail-closed), and executed a fresh `git init` + `git commit` (`ebda1399...`) +
       `git clone --no-local` offline reproduction (`208.17 s`, `65/65` debug & release, `63/63`
       no-default, `96/96` bench smoke) archived in `files/s8_audit_bundle_v2/SHA256SUMS.txt`
       (`17d3790708e11933c12af043cc8f69b0e7f7fff920016cf5747ebc572c1cbaf5`).
  - Local S1–S8 assurance roadmap complete; external gates `RB-01`–`RB-05` remain open.
- **2026-12-19 | S8 re-validation audit | Snapshot `10a57529bdfd16dcac71da7cf65ca3aa5394468604e21811c966db475d6aefab`**
  - Independent sign-off audit verified `41/41` workspace SHA-256s, `8/8` historical snapshots,
    `6/6` S2–S7 report checksums, `18/18` claims, `66/66` Cargo dependency roles/versions/licenses,
    `5,728/5,728` bundle files, `24/24` self-tests, and `8/8` prior negative CLI cases, and reopened
    S8 for three remaining verifier findings (`S8-R1`–`S8-R3`):
    1. `S8-R1` (Medium): Verifier enforced exact dispositions only on the 3 release-blocker claims,
       accepting promotion of `SIDE-01` from `Pending external review` to `Supported (scoped)`.
    2. `S8-R2` (Medium): Report SHA-256s were checked globally in `AUDIT_PACKAGE_S8.md` rather than
       per sprint row (accepting swapped S2/S3 hashes), and `_extract_roadmap_snapshots` did not
       require the final `S8` closeout entry in `ASSURANCE_ROADMAP.md`.
    3. `S8-R3` (Medium): Replacing the documented Git-clone commit SHA-1 with `'0'*40` passed bundle
       verification, and post-clone tracker updates (`324` vs finalized link count) needed explicit
       commit/log reconciliation and finalized audit-documentation pinning.
  - Next: remediate `S8-R1`–`S8-R3`, add regressions for all 4 newly demonstrated cases + unrecorded
    tracker edits, and archive a finalized 50-file Git-clone verification sign-off bundle.
- **2026-12-19 | S8 R1-R3 final remediation & sign-off | Snapshot `82f92f1f14c9e251b169f24c28db2b424654818c10cf57f227f7d1bca5566e29` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`, untouched)**
  - Closed all three remaining S8 verifier findings (`S8-R1`–`S8-R3`) while keeping `s4_audit_bundle`,
    `s5_audit_bundle`, `s6_audit_bundle`, `s7_audit_bundle`, `s8_audit_bundle`, and `s8_audit_bundle_v2`
    byte-for-byte untouched:
    1. `S8-R1`: Enforced individual approved disposition categories across all `18/18` claims in
       [`s8_audit_verifier.py`](../tools/s8_audit_verifier.py) (`EXPECTED_CLAIM_DISPOSITIONS`), rejecting
       promotions such as `SIDE-01` -> `Supported (scoped)`.
    2. `S8-R2`: Bound each `S1`–`S8` row in [`AUDIT_PACKAGE_S8.md`](./AUDIT_PACKAGE_S8.md) Section 3.1
       explicitly to its designated report path and live SHA-256 (including [`SECURITY_CLAIMS_REGISTER.md`](./SECURITY_CLAIMS_REGISTER.md)
       SHA-256 `74b973df5fa1010709a0f6628d0fe32437281a64238d58933100889a5f5f022a`), required the final
       `S8` closeout snapshot in this roadmap, and pinned finalized [`AUDIT_PACKAGE_S8.md`](./AUDIT_PACKAGE_S8.md)
       SHA-256 `b725c58bd55272d81d16c5393ab66fdb9e937ccf9a9a17c738b8807aaae1395a` here.
    3. `S8-R3`: Enforced row-by-row Section 3.2 bundle digests, step-by-step log/summary reconciliation,
       exact Git-clone commit SHA-1 (`ebda1399e6d4992a457eeabbd61005883340c44c`) matching across
       `git_clone_summary.json`, `git_clone_repro.log`, `AUDIT_PACKAGE_S8.md`, and this roadmap, and
       added `files/s8_final_signoff/` (`REPO_50_FILES_SHA256SUMS.txt` pinning all `50/50` finalized
       repository files + exact post-closeout `git clone` Markdown link-count parity).
  - Expanded `--self-test` to `29` negative/positive regressions (`12/12` CLI tamper cases rejected
    fail-closed). Local S1–S8 assurance roadmap signed off; external gates `RB-01`–`RB-05` remain open.
- **2026-12-19 | S8 re-audit | Snapshot `82f92f1f14c9e251b169f24c28db2b424654818c10cf57f227f7d1bca5566e29`**
  - Independent re-audit confirmed closure of all nine prior findings (`S8-V1`–`S8-V6`, `S8-R1`–`S8-R3`;
    `41/41` workspace, `50/50` repo files, `8/8` sprint rows, `18/18` claims, `66/66` Cargo SBOM,
    `5,728/5,728` historical bundle files, `29/29` self-tests) and flagged one remaining verifier check
    (`S8-R4`, Medium): `s8_final_signoff` checked the commit, `50`-file manifest file, and link count
    without reconciling all `4` ordered verification steps (`exit=0`) and the `repo_50_manifest_sha256`
    line inside `final_git_clone_verify.log`.
- **2026-12-19 | S8 R4 final remediation & sign-off | Snapshot `747352ee3390bc15a7aa1d4f4643a46cdf0e36cba2351548932f7028c36c659b` (`Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`, untouched)**
  - Closed `S8-R4` in [`s8_audit_verifier.py`](../tools/s8_audit_verifier.py) (`_verify_final_signoff_bundle`),
    preserving `files/s8_final_signoff/` (`9055e5a0...`, `2ad24709...`) and all `s4`–`s8_audit_bundle_v2`
    evidence untouched (`ebda1399e6d4992a457eeabbd61005883340c44c`) while generating authoritative
    `files/s8_final_signoff_v2/`:
    * Enforces all `4` ordered final verification steps (`s8_verifier_check`, `s8_verifier_selftest`,
      `cargo_fmt_check`, `cargo_doc_strict`), `exit=0` on every step in both log and summary, authentic
      per-step output markers, and 3-way `repo_50_manifest_sha256` equality across
      `REPO_50_FILES_SHA256SUMS.txt`, `final_git_clone_summary.json`, and `final_git_clone_verify.log`.
    * Added `3` dedicated `S8-R4` negative regressions (`32/32` `--self-test` cases; `3/3` isolated CLI
      cases rejected fail-closed) and pinned finalized [`SECURITY_CLAIMS_REGISTER.md`](./SECURITY_CLAIMS_REGISTER.md)
      (`b54f4830e4c1c6ed880f9f7ec3f1d318a4b8bf9d963efed50ad1ca615f436333`) and
      [`AUDIT_PACKAGE_S8.md`](./AUDIT_PACKAGE_S8.md) (`447d2b5f9c2d519477d16d0eec6a286cc5ce88dab15470779f109c2465eb806b`;
      post-S8 GitHub Markdown/MathML escape revision `36d897da7ded4b0738051b86c815696a1c46777d6b1a818b04145a10d7c937cf`
      with historical S8 digests preserved in [`S8.sha256`](./assurance/S8.sha256)).
  - Local S1–S8 assurance roadmap signed off; external gates `RB-01`–`RB-05` remain open.
