# Sprint 8 (`S8`) external audit package, standards mapping & evidence index

This document assembles the Sprint 8 (`S8`) audit package for [`clathrate`](../README.md)
(`v0.1.0` 3-crate Rust Edition 2024 workspace: `clathrate-core`, `clathrate-sys`, and
`clathrate-ffi`), completing the eight-sprint local assurance roadmap in
[`ASSURANCE_ROADMAP.md`](./ASSURANCE_ROADMAP.md).

> **Assurance Scope & Non-Certification Notice**:
> 1. **Audit readiness, not production certification**: Completing Sprints `S1`–`S8` prepares
>    `clathrate` for independent cryptographic, entropy, and systems review with reproducible
>    harnesses, pinned digests, and explicit negative controls. It does **not** certify any
>    entropy source, approve `XDRBG` under NIST SP 800-90A, confer FIPS 140-3 / Common Criteria
>    validation, or prove side-channel / compromised-OS security.
> 2. **Strict candidate separation**: **`Xdrbg256` (`SHAKE256`, FIPS 202 XOF)** is the primary
>    production-review candidate. **`Xdrbg512` (`SHAKE512`, `c = 1024 b`)** uses a non-FIPS 202
>    XOF (`smuellerdd/leancrypto` extension) and 2-block counter-mode `SHA3-512` seed expansion,
>    and is tracked on a separate experimental track; evidence for one variant never qualifies
>    the other.
> 3. **Frozen production code & lockfile**: Across Sprints `S2`–`S8`, zero production cryptographic
>    behavior, C ABI declarations ([`clathrate.h`](../clathrate-ffi/include/clathrate.h)), or
>    dependency manifests ([`Cargo.toml`](../Cargo.toml), [`Cargo.lock`](../Cargo.lock) SHA-256
>    `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`) were modified, save
>    test-only `#[cfg(test)]` hooks in S3 and compiling out an unused non-test WASM timer helper
>    in S5 (`S5-F4`).

---

## 1. Executive Release Blockers & Disposition Summary

The complete 18-item security claims matrix (`PRIM-01`..`ABI-01`) is maintained in
[`SECURITY_CLAIMS_REGISTER.md`](./SECURITY_CLAIMS_REGISTER.md#3-complete-security-claims-register-s8).
Every claim has been assigned an explicit disposition (`3` `Supported (scoped)`, `9` `Qualified`,
`3` `Pending external review`, `2` `Unverified (release blocker)`, and `1` `Withdrawn (release blocker)`):

| Blocker / Gate ID | Affected Claim(s) & Scope | Root Technical Finding | Required Remediation / Gate Before Claiming in Production |
| --- | --- | --- | --- |
| **RB-01 (`ENT-01`)** | `CpuJitterSource` `500 mbit/u64` physical min-entropy credit (all OS targets) | `SP800-90B_EntropyAssessment v1.1.8` on `Mac15,6` (`24 MHz` `mach_continuous_time`) showed projected-history truncation (`S4 V1`), `rotl(1) ^ delta` bit cancellation (`S4-F2`), Background-QoS `exec_cold_lsb0` `H_r = 0.470 < 0.500`, `debug` `inproc_cold_lsb0` sanity failure (`301 > 268`), and `0` runs on Linux/Windows/`x86_64` ([S4](./ENTROPY_ASSESSMENT_S4_REPORT.md)). | **Release Blocker for physical-entropy / ESV claims**: Either treat `CpuJitterSource` as a `0`-credit defense-in-depth hedge under `ENT-02` OS trust, or redesign the noise extractor, build a stochastic physical model, and qualify raw captures per host family. |
| **RB-02 (`COND-02`)** | `ClathrateRbgConfig::strict_hybrid()` / `CLATHRATE_FLAG_STRICT_HYBRID` compromised-OS resistance | `EntropyAccumulator` sums `NonPhysical` and `Physical` credits into one counter (`S4-F5`/`V2`): `OsEntropySource::new()` supplies `480,000 mbit` in Round `0`, so only `1` `CpuJitterSource` batch (`8` `u64` words = `4.0` nominal bits) is pulled, and high-level APIs cannot zero built-in OS credit ([S4](./ENTROPY_ASSESSMENT_S4_REPORT.md)). | **Release Blocker (unconditional claim withdrawn)**: Split `QuorumPolicy` / `EntropyAccumulator` into separate `NonPhysical` and `Physical` min-entropy floors, expose OS-credit configuration, and pair with a physically qualified entropy source (`RB-01` or `ENT-03`). |
| **RB-03 (`VAULT-02`)** | Live VM snapshot/clone auto-healing (`/dev/vmgenid` & non-Linux guests) | `/dev/vmgenid` is Linux/Android-only (falling back to `[0u8; 16]` when absent), unavailable on macOS/Windows/WASM/MCU, and untested on any live hypervisor (`QEMU`/`Firecracker`/`Hyper-V`) ([S5](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md)). | **Release Blocker for VM snapshot-safety claims**: Execute live snapshot-restore divergence tests on target Linux hypervisors and document mandatory `generate_pr` / explicit reseed hooks where `/dev/vmgenid` is absent. |
| **RB-04 (Multi-OS & Silicon Execution)** | Native Linux `x86_64`/`aarch64`, Windows `x86_64`, `RDSEED`/`RNDRRS` (`ENT-03`, `VAULT-01`, `ABI-01`) | All S1–S8 dynamic execution ran on `Mac15,6` (`aarch64-apple-darwin`); Linux `MADV_WIPEONFORK`/`MADV_DONTDUMP`/`SYS_getrandom`, Windows `ProcessPrng`/`VirtualLock`, `RDSEED`/`FEAT_RNG`, WASI/Browser WASM, and Cortex-M were only compile/CI-configured ([S5](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md)). | **Platform Qualification Gate**: Execute CI and native hardware qualification matrices on Linux (`x86_64`/`aarch64`), Windows MSVC, `RDSEED`/`FEAT_RNG` hosts, and target WASI/MCU runtimes before claiming support beyond macOS ARM64. |
| **RB-05 (External Crypto & Side-Channel Audit)** | `DRBG-01`..`03`, `COND-01`, `SIDE-01` (`Xdrbg256`, `Xdrbg512`, `Sha3_512` conditioner, LLVM asm) | Multi-chunk `\|dest\| > MAX_CHUNK` + `\|alpha\| > 0` convention differs from `leancrypto` (`S2`), `Xdrbg512` uses non-FIPS `SHAKE512` + 2-block counter-mode `SHA3-512`, `valgrind_timecop.c` omits `Sha3_512` (`S5-F5`), and machine-code constant-time instructions are unaudited. | **External Audit Gate (`1.0 RC`)**: Commission independent third-party cryptographic review and per-target binary side-channel / stack-erasure verification. |

---

## 2. Standards & Specification Mapping

Per the Sprint 8 exit criteria, the table below maps `clathrate` against all seven normative and
evaluation references, recording exact editions, scope applicability, and **strictly separating
primitive conformance from DRBG construction approval or cryptographic module validation**:

| Standard & Exact Edition | Normative Scope | `clathrate` Component(s) | Primitive Conformance vs Construction / Module Status | Verified Local Evidence (`S1`–`S7`) | Documented Gaps & Non-Compliance Boundaries |
| --- | --- | --- | --- | --- | --- |
| **NIST FIPS 202** (*SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions*, August 2015, DOI `10.6028/NIST.FIPS.202`) | `Keccak-p[1600, 24]`, `SHA3-512` (`c=1024, r=576`, `0x06`), `SHAKE256` (`c=512, r=1088`, `0x1F`) | `clathrate_core::{Sha3_512, Shake256}` (`Shake512` excluded) | **Primitive algorithm conformance only (`PRIM-01`)** — **not** a NIST CAVP algorithm certificate and **not** FIPS 140-3 module validation. `Shake512` (`c=1024, r=576`, `0x1F`) is **outside FIPS 202** (`PRIM-02`). | Official NIST CSRC PDFs + CAVS 19.0 byte-oriented `.rsp` vectors + 3D bit-cube FIPS 202 §3.2 model + fail-closed OpenSSL 4.1.1 differential ([S2](./CONFORMANCE_S2_REPORT.md)). | Bit-length inputs `len % 8 != 0` are out of scope (byte-oriented API only); no CAVP submission; `Shake512` is a non-standard `leancrypto` extension. |
| **NIST SP 800-90A Rev. 1** (*Recommendation for Random Number Generation Using Deterministic Random Bit Generators*, June 2015, DOI `10.6028/NIST.SP.800-90Ar1`) | Approved DRBG mechanisms (`Hash_DRBG`, `HMAC_DRBG`, `CTR_DRBG`), lifecycle (`Instantiate`, `Reseed`, `Generate`), max `2^48` requests/reseed | `Xdrbg256`, `Xdrbg512` (`DEFAULT_MAX_GENERATE_CALLS = 1 << 20` = `1,048,576` calls & `DEFAULT_MAX_BYTES_PER_SEED = 64 MiB` in both `XdrbgCore::new_unseeded()` and `ClathrateRbgConfig::default()`, plus `300 s` interval in `clathrate-sys`) | **Construction NOT approved in SP 800-90A Rev. 1** (`XDRBG` is a 2024 sponge/XOF DRBG proposal, not `Hash`/`HMAC`/`CTR_DRBG`). Lifecycle API & reseed-counter semantics are analogous only. | Default `2^20`-call / `64 MiB` / `300 s` reseed enforcement (strictly below SP 800-90A's `2^48` ceiling; caller-overridable via `set_reseed_limits`), `NotInstantiated` / `ReseedRequired` fail-closed state machine, and output zeroization verified in [S3](./MATH_VERIFICATION_S3_REPORT.md) & [S5](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md). | Cannot claim SP 800-90A Rev. 1 DRBG compliance or CMVP FIPS 140-3 DRBG approval unless NIST adopts `XDRBG` in a future SP 800-90A revision and a lab validates the module; `set_reseed_limits` accepts arbitrary `u64` if overridden by caller. |
| **NIST SP 800-90B** (*Recommendation for the Entropy Sources Used for Random Bit Generation*, January 2018, DOI `10.6028/NIST.SP.800-90B`) | Raw noise assessment, §3.1.5.1.1 vetted conditioning (`SHA3-512`), §4.3 `>= 1,024`-sample startup tests, §4.4.1 `RCT`, §4.4.2 `APT` (`W=1024` binary, `W=512` non-binary) | `Sp90bHealthMonitor`, `MonitoredSource`, `EntropyAccumulator`, `CpuJitterSource` | **Partial mechanism alignment; NOT ESV-certified**. Single-block `SHA3-512` (`64 B` `Xdrbg256` seed, `n_out = 512`) uses a §3.1.5.1.1 vetted hash function; `128 B` `Xdrbg512` seed uses a **custom 2-block counter-mode `SHA3-512` extension** (`n_out = 1024 > nw = 512`). | Exhaustive `4,096,000` RCT + `180,000` 160-digit Decimal APT checks ([S3](./MATH_VERIFICATION_S3_REPORT.md)); `SP800-90B_EntropyAssessment v1.1.8` raw-noise & restart campaign on `Mac15,6` ([S4](./ENTROPY_ASSESSMENT_S4_REPORT.md)). | **Major gaps**: (1) `ENT-01` `CpuJitterSource` lacks a stochastic physical model and failed `0.500 b` restart floor under Background QoS (`0.470 b`); (2) §3.1.5.1.2 narrow-pipe full-entropy (`512 b`) requires `>= 576 b` input entropy whereas `Xdrbg256` targets `384`/`320` nominal bits; (3) `S3-F2` `e=50` cutoff plateau `>= 24,803 mbit`, `S3 V1` non-IID window rate, `S3-F3` strike reset, `S4-F3` period-25 deterministic clock blindspot; (4) no on-demand health-test API (§4.2) without recreating handle. |
| **NIST SP 800-90C** (*Recommendation for Random Bit Generator (RBG) Constructions*, Final, September 2025, DOI `10.6028/NIST.SP.800-90C`; cf. NIST IR 8446, Jan 2026) | Full RBG constructions (`RBG1`, `RBG2`, `RBG3`) composing SP 800-90A DRBGs with SP 800-90B entropy sources and `prediction_resistance_request` | `ClathrateRbg{256,512}::{generate, generate_pr}`, `GlobalClathrateRbg::{fill, fill_pr}` | **Architectural pattern only (`RBG2`-like); NOT SP 800-90C compliant**, because SP 800-90C mandates both an SP 800-90A approved DRBG and an SP 800-90B validated live entropy source. | Live reseeding on `generate_pr`/`fill_pr`, failed-reseed fail-closed error propagation, and dirty-buffer clearing verified in [S5](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md) (`16.04 µs` `generate_pr(64 B)` in [S7](./PERFORMANCE_BASELINE_S7_REPORT.md)). | Underlying DRBG (`XDRBG`) is not in SP 800-90A Rev. 1; `OsEntropySource` is an OS DRNG (`RBGC` / `NTG.1`-style upstream), `CpuJitterSource` is unvalidated (`ENT-01`), and `strict_hybrid` lacks a physical entropy floor (`COND-02`). |
| **IACR ToSC 2024(1) `XDRBG` Specification** (Kelsey, Lucks, Müller, *"XDRBG: A Proposed Deterministic Random Bit Generator Based on Any XOF"*, Vol. 2024, No. 1, pp. 5–34, March 2024) | Generic XOF-based DRBG (`Instantiate`, `Reseed`, `Generate`), fast-key-erasure chunking (`maxout`), Appendix B.2 `encode = 85n + \|alpha\|` (`<= 84 B`), Theorem 1 & Table 2 classical/Grover bounds | `Xdrbg256` (`SHAKE256`, `\|V\|=64 B`, `maxout=344 B`), `Xdrbg512` (`SHAKE512`, `\|V\|=128 B`, `maxout=304 B`) | **`Xdrbg256` directly implements ToSC 2024 `SHAKE256` proposal (`DRBG-01`, `DRBG-02`)**; `Xdrbg512` instantiates the generic construction with non-FIPS `SHAKE512` (`leancrypto` parameters, `DRBG-03`). | Exact match on `leancrypto` `EXP1`/`EXP83`/`EXP84` KATs, `143`/`110`/`88`-pair Cartesian reseed matrices ([S2](./CONFORMANCE_S2_REPORT.md)), exhaustive `255`-tag bijection ([S3](./MATH_VERIFICATION_S3_REPORT.md)), and `28 GiB` PractRand + TestU01 + NIST STS per variant ([S6](./STATISTICAL_REGRESSION_S6_REPORT.md)). | (1) Multi-chunk `\|dest\| > maxout` with `\|alpha\| > 0`: ToSC 2024 §7.5 specifies single-chunk `l <= maxout`; `clathrate` passes `alpha` on chunk `0` and `&[]` on chunks `i >= 1` whereas `leancrypto`/`CycloneCRYPTO` repeat `alpha` on every chunk (`S2` open review item); (2) public `xdrbg_encode_tag` requires caller `domain <= 2` (`S3-F1`). |
| **ISO/IEC 18031:2025** (*Information technology — Security techniques — Random bit generation*, Edition 3, February 2025; supersedes `ISO/IEC 18031:2011` + `Cor 1:2014` + `Amd 1:2017`) | Conceptual model and security requirements for NRBGs (physical/non-physical noise, health tests, conditioning) and DRBGs (internal state isolation, backward/forward secrecy, reseeding) | Workspace architecture (`clathrate-core` DRBG + conditioning/health, `clathrate-sys` sources + page vault) | **High-level conceptual mapping only (proprietary ISO text not held in-repo; no clause-level compliance claimed)**. Separates deterministic core from noise sources, health gates, and memory vaulting. | State zeroization, non-`Clone` handles, chunk-level backward secrecy, prediction-resistant reseeding, and health quarantine verified locally ([S3](./MATH_VERIFICATION_S3_REPORT.md), [S5](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md)). | `XDRBG` and `SHAKE512` are not ISO-standardized DRBG mechanisms; `ENT-01` physical noise model and `COND-02` hybrid entropy floor remain unestablished; no accredited ISO/IEC 18031 evaluation performed. |
| **BSI AIS 20 / AIS 31 (Version 3.0)** (Peter & Schindler, *"A Proposal for Functionality Classes for Random Number Generators, Version 3.0"*, BSI, September 2024; updates Killmann & Schindler v2.0, 2011) | German Common Criteria RNG classes: `DRG.2`, `DRG.3` ($\ge 240\text{ b}$ min-entropy state, backward + enhanced backward + forward secrecy on reseed), `DRG.4` (hybrid with online PTRNG), `DRT.1` (DRNG tree), `PTG.2`/`PTG.3`, `NTG.1` | `Xdrbg256`/`Xdrbg512` (`DRG.3`-inspired core); `ClathrateRbg*` under OS seeding (`DRT.1`-like downstream consumer of OS RNG) | **Conceptual comparison only (no BSI CC evaluation or AIS 20/31 class compliance claimed)**. Core `XDRBG` is architecturally analogous to `DRG.3` design goals when externally seeded with $\ge 256\text{ b}$ min-entropy, while full engine is **neither `DRG.4` nor `PTG.2`/`PTG.3`**. | Sub-chunk state overwrite (`<= 344 B` / `<= 304 B`) implements fast-key-erasure backward secrecy (`DRBG-04`); `reseed` / `generate_pr` mixes fresh seed input (`DRBG-05`) ([S3](./MATH_VERIFICATION_S3_REPORT.md), [S5](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md)). | Formal AIS 20/31 compliance requires accredited conformity evaluation of `XDRBG`/`SHAKE512` and environment integration; `CpuJitterSource` lacks a formal AIS 31 stochastic model (`ENT-01`, `S4-F3` mod-25 clock blindspot), and `strict_hybrid` pulls only `1` jitter batch (`COND-02`). |

---

## 3. `S1`–`S8` Evidence Index by Workspace Snapshot & Artifact Digest

All sprints pinned the exact `Cargo.lock` SHA-256
`4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`. Current `41`-file
workspace composite snapshot SHA-256 (verified by [`tools/s8_audit_verifier.py`](../tools/s8_audit_verifier.py)):
`747352ee3390bc15a7aa1d4f4643a46cdf0e36cba2351548932f7028c36c659b` (finalized `AUDIT_PACKAGE_S8.md`
is itself SHA-256-pinned inside the final `S8` closeout entry of [`ASSURANCE_ROADMAP.md`](./ASSURANCE_ROADMAP.md),
and all `50/50` repository files are pinned in `files/s8_final_signoff_v2/REPO_50_FILES_SHA256SUMS.txt`).

### 3.1 Repository Reports & Verification Harnesses

| Sprint | Historical Final Snapshot (`30`/`40`/`41`-file Composite) | Primary Report & Live `SHA-256` | In-Repo Verification Harnesses & Tooling | Key Verified Counts & Scope |
| :---: | --- | --- | --- | --- |
| **`S1`** | `20b86ef8edd55c7b85d7bfa26610809119999ffd5e6f5d0953938aeb9be02a88` (initial S1/S2 remediation `de06ba9c9e001d5c8c752467e2d47f3a439cea91b816fd3d9e25ffab807cb11e`) | [`SECURITY_CLAIMS_REGISTER.md`](./SECURITY_CLAIMS_REGISTER.md) (`b54f4830e4c1c6ed880f9f7ec3f1d318a4b8bf9d963efed50ad1ca615f436333`, updated through S8) | [`clathrate-ffi/tests/c_abi_smoke.rs`](../clathrate-ffi/tests/c_abi_smoke.rs) | Fixed Cargo profile/target propagation & `SIGABRT` signal verification; clean + warm `24/24` -> `32/32` baseline; initial trust model. |
| **`S2`** | `20b86ef8edd55c7b85d7bfa26610809119999ffd5e6f5d0953938aeb9be02a88` (initial `de06ba9c9e001d5c8c752467e2d47f3a439cea91b816fd3d9e25ffab807cb11e`) | [`CONFORMANCE_S2_REPORT.md`](./CONFORMANCE_S2_REPORT.md) (`7b6a776825b7401efbc9f15b80e56d5ab34aecbdebfe7d735eb3389ce7aec48d`) | [`clathrate-core/tests/cryptographic_conformance.rs`](../clathrate-core/tests/cryptographic_conformance.rs) (`8` tests) | NIST CSRC + CAVS 19.0 `.rsp` + `leancrypto` KATs + 3D bit-cube spec model + fail-closed OpenSSL 4.1.1 `_hashlib` (`143`/`110`/`88` Cartesian reseed pairs; `32/32` tests). |
| **`S3`** | `e686613acb36b345d182d7b1943f28acbaf3fbc5f54b8d1ba078d4607ae8ce9e` (initial `907aef8a888d15f834d5699472c2b76f5b9afc4db56905cf7aa8354767da61ee`) | [`MATH_VERIFICATION_S3_REPORT.md`](./MATH_VERIFICATION_S3_REPORT.md) (`15052139f300eecd6149a4cce4e5e2fa29674e6557288e80268d9d611c831e5a`) | [`clathrate-core/tests/math_verification.rs`](../clathrate-core/tests/math_verification.rs) (`7` tests), [`dyadic_float_verification.rs`](../clathrate-sys/tests/dyadic_float_verification.rs) (`1` test) | Exhaustive `255` tags, `16.83M` Lemire pairs (`w=8,12`), `16.78M` `f32_01`, `4.096M` RCT, `24k` Q38, `65k` recurrences, `180k` 160-digit Decimal APT, `2,000`-trace models (`42/42` tests; `S3-F1`..`F4`). |
| **`S4`** | `005bc23651fc14ecde406e45c3fcb66f087dbf8aa762470b701fd5bcaa916db2` (re-audit `75d08e66a46c8c405d028e39ab67bec69603d4662638bc478b8a45908c3e5f53`) | [`ENTROPY_ASSESSMENT_S4_REPORT.md`](./ENTROPY_ASSESSMENT_S4_REPORT.md) (`37bee0c8431395ac82a5c738fa314b37af22b67c243c631e8232054af74e85e8`) | [`clathrate-sys/tests/entropy_source_model.rs`](../clathrate-sys/tests/entropy_source_model.rs) (`5` tests), [`tools/s4_replay.py`](../tools/s4_replay.py) | `SP800-90B_EntropyAssessment v1.1.8` (`40` `ea_non_iid`, `12` `ea_iid`, `21` `ea_restart` runs); established `ENT-01` & `COND-02` release blockers and `S4-F1`..`F5`. |
| **`S5`** | `6607c2ee782136a373700749e831802a14db735c70864972c6d668dda4b51479` (initial `779acad51fc47d30271a0bd3bc5a0e5bb11cb3b942634023a9994a4d320f4f96`) | [`IMPLEMENTATION_ASSURANCE_S5_REPORT.md`](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md) (`a7726308d47901cfcf0434b7a2aaa96f8b3bf3957d65532ec41cda7a019a2598`) | [`lifecycle_and_concurrency.rs`](../clathrate-sys/tests/lifecycle_and_concurrency.rs), [`ffi_lifecycle_and_cpp_abi.rs`](../clathrate-ffi/tests/ffi_lifecycle_and_cpp_abi.rs) | `57/57` debug/release, `39/39` Rust ASan, C11/C++17/C++20 static+dynamic ASan+UBSan (`16` macros, `23` funcs), `16` Miri passes, Cortex-M/WASI/WASM `-Zbuild-std` Clippy (`S5-F1`..`F5`). |
| **`S6`** | `9ae82ee437472da0e70a78a3810c139845523b4d9dae12e82f34b94e5b14a741` | [`STATISTICAL_REGRESSION_S6_REPORT.md`](./STATISTICAL_REGRESSION_S6_REPORT.md) (`01b1fc3df6fa9e3cd009ce33ee12af08e2e3a90f13f7e4866857674fab961574`) | [`statistical_regression_streams.rs`](../clathrate-core/tests/statistical_regression_streams.rs) (`4` tests), [`tools/s6_statistical_runner.py`](../tools/s6_statistical_runner.py) (`27` self-tests) | `S6-v2.0` (`campaign_v3`): `43` primary + `14` follow-up runs (`28 GiB` PractRand, TestU01 `SmallCrush`/`Rabbit`/`Alphabit`, NIST STS `2.1.2` per variant; `0` reproduced anomalies; `61/61` tests). |
| **`S7`** | `9df5196e6f9b158c09f37c4392c7d1b056107f81a43867f6236c28f7a0c271e6` | [`PERFORMANCE_BASELINE_S7_REPORT.md`](./PERFORMANCE_BASELINE_S7_REPORT.md) (`9c3dec7218a4a0745e4e40af47855b5a91a059af7a6167984fb9480992bc2c8a`) | [`rbg_vs_os.rs`](../clathrate-sys/benches/rbg_vs_os.rs) (`96` benches in `9` groups), [`performance_and_footprint.rs`](../clathrate-sys/tests/performance_and_footprint.rs) (`4` tests), [`tools/s7_perf_runner.py`](../tools/s7_perf_runner.py) (`24` self-tests) | `288` primary + `69` default-reseed concurrency full Criterion series (`0` `--quick`), Mach RSS (`21.00 KiB`/handle), `#![no_std]` `.o` (`8.30 KiB` `__text`), C11 ABI probes (`65/65` tests). |
| **`S8`** | `747352ee3390bc15a7aa1d4f4643a46cdf0e36cba2351548932f7028c36c659b` (prior `82f92f1f14c9e251b169f24c28db2b424654818c10cf57f227f7d1bca5566e29`, `10a57529bdfd16dcac71da7cf65ca3aa5394468604e21811c966db475d6aefab`, `dec439c9a7db3a1df7fd29dc2f759ee26868d2a49fa466b94df9ff424aaa81ed`) | [`AUDIT_PACKAGE_S8.md`](./AUDIT_PACKAGE_S8.md) (pinned in [`ASSURANCE_ROADMAP.md`](./ASSURANCE_ROADMAP.md)) & [`SECURITY_CLAIMS_REGISTER.md`](./SECURITY_CLAIMS_REGISTER.md) (`b54f4830e4c1c6ed880f9f7ec3f1d318a4b8bf9d963efed50ad1ca615f436333`) | [`tools/s8_audit_verifier.py`](../tools/s8_audit_verifier.py) (`32` self-tests) | Complete 18-claim register, 7-standard gap matrix, 66-crate Cargo-verified SBOM, 15-file Markdown link/anchor verification, row-bound S4–S8 bundle verification, and isolated `git clone` + 50-file 4-step sign-off. |

### 3.2 Preserved Local Session Evidence Bundles (`files/*_audit_bundle*`)

Large raw captures, third-party binary toolchains, and multi-run Criterion/statistical logs are
preserved outside the repository tree under the session `files/` workspace with SHA-256 manifests
(no live production seeds or private keys were ever captured):

| Session Bundle | File Count | Pinned Manifest / Summary Digests (`SHA-256`) | Contents & Preservation Status |
| --- | ---: | --- | --- |
| **`s4_audit_bundle/`** | `221` | `221`-file tree composite: `2e1d47454afeda16c62e9c656ef634d812811e5dc8c091cb571aa4916d058529`<br>`tools/SHA256SUMS.txt`: `be89205f6eeb8238bec607fb5ddab3b00f700205ff263c7a6e7b004aa42349e3`<br>`captures/release_default/capture_summary.json`: `8e398ac583985cda5b73419d3ce3252774b75a43ced76a396dc2964894a40d98`<br>`captures/release_bg_hint/capture_summary.json`: `1a73c216f2e5ef22365309216c025703d04aa8706c6dc8a3bb7017a725bd12b8`<br>`captures/debug_default/capture_summary.json`: `9c5a910d33f7ce3278d1b49621953bcf16211b4f634b77d9d34a1017ab36a438`<br>`replay_r3/runs.jsonl`: `b16d91fae0909cf066f3abb0e62da8715afbac57b058c09871cbdd4a3cfe7c54` | NIST `SP800-90B_EntropyAssessment v1.1.8` binaries (`ea_iid`, `ea_non_iid`, `ea_restart`, `ea_transpose`), `66` synthetic/raw `.bin` captures & summaries (`63` `.bin` SHA-256s verified), `75` original logs, and `74` `replay_r3` verification outputs. |
| **`s5_audit_bundle/`** | `8` | `SHA256SUMS.txt`: `0d920c86f0cdf4f4c1ea4561d31f11d61e713d86adc2d4351e7e674c89a9bdd4`<br>`REAUDIT_SHA256SUMS.txt`: `85f9b54c038885065d5ecba6a4087f87401b36932ac52cea9d19a14caa5c23c5` | Original Miri (`miri_compatible_paths.log`), Rust ASan, and cross-target logs + re-audit native (`57/57`), ASan (`39/39`), and `-Zbuild-std` cross-target logs (`8/8` files verified). |
| **`s6_audit_bundle/`** | `316` | `SHA256SUMS.txt` (`315` entries): `5b988e4def06df788c37116d724d3a8210680e0973121fc44d69fb7cd91223e5`<br>`PREDEFINED_PROTOCOL_V2.json`: `67f9e5672230e189d814fe3a4d0c53a9dcbba4b574667ae86376a47c406456a0` | PractRand `0.94`, TestU01 `1.2.3`, NIST STS `2.1.2` binaries/templates, positive/negative control logs, preserved `campaign_v1` & `campaign_v2` (`S6-v1.0`), and authoritative `campaign_v3` (`S6-v2.0`). |
| **`s7_audit_bundle/`** | `5,177` | `SHA256SUMS.txt` (`5,176` entries): `810a5c2b0487a92b25205885f21464ac659682793c899efbfc604c2a58338a3e`<br>Historical `4,620`-entry subset: `e6a480bd590029770f6a6ad5d3e54ce3cb06b450afe7c72002bde6398fa412d7`<br>`campaign_v2/perf_summary.json`: `dc2cf1022c5f1b256b80a25a938fe3280db7c4cdf48035eca2c1da967d1586b1`<br>`concurrency_default_reseed_v1/perf_summary.json`: `872504362ad797dde5a4757f709c9a2954fa2bbd5200e5693b6834c941ed43c6` | Host hardware profile, initial `--quick` smoke output, preserved `campaign_v1`, primary 3-run `campaign_v2` (`288` series + Mach RSS / Mach-O / C11 ABI JSONs), and 3-run `concurrency_default_reseed_v1` (`69` series). |
| **`s8_audit_bundle/`** | `3` | `SHA256SUMS.txt` (`2` entries): `f3385ce2547ccd46ca3d8554674cd32efbefee7ed19295364255794b618c7d47` | Preserved initial 50-file isolated source-export reproduction (`clean_checkout_repro.log`, `clean_checkout_summary.json`, **`211.83 s`** total across `10` cold-target steps, untouched). |
| **`s8_audit_bundle_v2/`** | `3` | `SHA256SUMS.txt` (`2` entries): `17d3790708e11933c12af043cc8f69b0e7f7fff920016cf5747ebc572c1cbaf5` | Full cold-build `git init` + `git commit` (`ebda1399e6d4992a457eeabbd61005883340c44c`) + `git clone --no-local` reproduction with `CARGO_NET_OFFLINE=true` (`git_clone_repro.log`, `git_clone_summary.json`, **`208.17 s`** across `10` steps; `65/65` debug & release, `63/63` no-default, `96/96` bench smoke; verified `324` pre-closeout Markdown links prior to appending post-run roadmap log entries). |
| **`s8_final_signoff/`** | `4` | `SHA256SUMS.txt` (`3` entries): `9055e5a0d10cb9b93321ddaed44f8f226ca474557c015f2b17f46c007ccface6`<br>`REPO_50_FILES_SHA256SUMS.txt`: `2ad2470919c9bac7ccfd6192501f8631171baa8553778a2224143845a1491c65` | Preserved S8-R3 `50`-file `git clone` (`87c9a6470c785751cfa0eecc7c38a504ccf58f39`, `29` self-tests, `337` links) sign-off bundle; superseded by authoritative `s8_final_signoff_v2/` (`32` self-tests, 4-step log/summary/manifest reconciliation). |

---

## 4. Dependency & License Inventory (`SBOM`)

### 4.1 Runtime, Optional/Build & Dev-Only Dependency Summary

`Cargo.lock` (`4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238`) locks **`66`
packages** (`3` workspace + `6` default/target + `11` optional-feature & associated build
dependencies + `46` dev-only benchmark crates = **`66`** total). Reported crate metadata lists
SPDX expressions offering `Apache-2.0`, `MIT`, `BSD-2-Clause`, `Unlicense`, or `Unicode-3.0`
options (note `r-efi 7.2.0` reports `MIT OR Apache-2.0 OR LGPL-2.1-or-later`). Metadata inspection
is a technical inventory, not legal advice; downstream distributors remain responsible for license
election, notice/attribution files, and legal review:

1. **Workspace Crates (`3` packages)**: `clathrate-core 0.1.0`, `clathrate-sys 0.1.0`, `clathrate-ffi 0.1.0` (`Apache-2.0`).
   * `clathrate-core` (`--no-default-features`) links **`1` external crate** (`zeroize 1.9.2`); default `rand-core` adds `rand_core 0.10.1`.
2. **Default / Target Dependencies (`6` packages)**: `zeroize 1.9.2`, `rand_core 0.10.1`, `libc 0.2.191` (Unix), `getrandom 0.4.4`, `cfg-if 1.0.5` (WASI/WASM), and UEFI target-cfg `r-efi 7.2.0` (Windows `ProcessPrng`/`VirtualAlloc` FFI is declared directly in `platform.rs` without `windows-sys`).
3. **Optional `wasm-js` Feature & Associated Build Dependencies (`11` packages)**: Enabling `--features wasm-js` pulls `js-sys 0.3.107` and `wasm-bindgen 0.2.130`, plus `9` proc-macro / `[build-dependencies]` crates (`bumpalo 3.20.4`, `proc-macro2 1.0.107`, `quote 1.0.47`, `rustversion 1.0.23`, `syn 3.0.10`, `unicode-ident 1.0.27`, `wasm-bindgen-macro 0.2.130`, `wasm-bindgen-macro-support 0.2.130`, `wasm-bindgen-shared 0.2.130`).
4. **Dev-Only Benchmark Tree (`46` packages)**: Reachable exclusively via `[dev-dependencies]` (`criterion 0.8.2` in `clathrate-sys/benches/rbg_vs_os.rs`); never linked into library, `staticlib`, or `cdylib` artifacts.

### 4.2 Complete `Cargo.lock` Dependency & License Inventory

| Crate | Version | Scope / Role | SPDX License Expression | `crates.io` SHA-256 (`Cargo.lock`) |
| --- | --- | --- | --- | --- |
| `aho-corasick` | `1.1.5` | `dev-only (criterion)` | `Unlicense OR MIT` | `c982642fa9e8606056828ee9a8505737230110bb1099153c79efe865c59d12ba` |
| `alloca` | `0.4.0` | `dev-only (criterion)` | `MIT` | `e5a7d05ea6aea7e9e64d25b9156ba2fee3fdd659e34e41063cd2fc7cd020d7f4` |
| `anes` | `0.1.6` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `4b46cbb362ab8752921c97e041f5e366ee6297bd428a31275b9fcf1e380f7299` |
| `anstyle` | `1.0.15` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `6c7a9e344b352bef7873e51ff425c2f90d5aa2a252db2b84289c93ff30beb3d7` |
| `autocfg` | `1.5.2` | `dev-only (criterion)` | `Apache-2.0 OR MIT` | `107d767ae7f210ff0fc54d5c3a5b82d419af40bac5d038cc0a8a85c1c9720d0c` |
| `bumpalo` | `3.20.4` | `runtime (opt wasm-js / build)` | `MIT OR Apache-2.0` | `87a0cf66fd1eb2fb7b822cb78370d82303750809bc6ba855f3f58e517d3238db` |
| `cast` | `0.3.0` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `37b2a672a2cb129a2e41c10b1224bb368f9f37a2b16b612598138befd7b37eb5` |
| `cc` | `1.14.0` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `e2c83b047f9bcb5587644e37662f4d130495e397921920a78a9f7508bb9f9fc9` |
| `cfg-if` | `1.0.5` | `runtime (default/target)` | `MIT OR Apache-2.0` | `4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600` |
| `ciborium` | `0.2.2` | `dev-only (criterion)` | `Apache-2.0` | `42e69ffd6f0917f5c029256a24d0161db17cea3997d185db0d35926308770f0e` |
| `ciborium-io` | `0.2.2` | `dev-only (criterion)` | `Apache-2.0` | `05afea1e0a06c9be33d539b876f1ce3692f4afea2cb41f740e7743225ed1c757` |
| `ciborium-ll` | `0.2.2` | `dev-only (criterion)` | `Apache-2.0` | `57663b653d948a338bfb3eeba9bb2fd5fcfaecb9e199e87e1eda4d9e8b240fd9` |
| `clap` | `4.6.10` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `50066ca966813ca8957ee15361752f19424a8ff620dbe9c8993d9f99d99b04b3` |
| `clap_builder` | `4.6.10` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `a0ed97c96ef4efb3cc84e09fa388df4463e7cc3224ec38d7b1d9e45749333590` |
| `clap_lex` | `1.1.2` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `e0921b3876b3a1df8a1c9f912e7f94342458022c2e84288015893d83c4d62a79` |
| `clathrate-core` | `0.1.0` | `workspace` | `Apache-2.0` | `workspace` |
| `clathrate-ffi` | `0.1.0` | `workspace` | `Apache-2.0` | `workspace` |
| `clathrate-sys` | `0.1.0` | `workspace` | `Apache-2.0` | `workspace` |
| `criterion` | `0.8.2` | `dev-only (criterion)` | `Apache-2.0 OR MIT` | `950046b2aa2492f9a536f5f4f9a3de7b9e2476e575e05bd6c333371add4d98f3` |
| `criterion-plot` | `0.8.2` | `dev-only (criterion)` | `Apache-2.0 OR MIT` | `d8d80a2f4f5b554395e47b5d8305bc3d27813bacb73493eb1001e8f76dae29ea` |
| `crunchy` | `0.2.4` | `dev-only (criterion)` | `MIT` | `460fbee9c2c2f33933d720630a6a0bac33ba7053db5344fac858d4b8952d77d5` |
| `either` | `1.19.0` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `0e9c71c2167ca323c882b99918929403426e2373ea17242ff5653e0d5e1058be` |
| `find-msvc-tools` | `0.1.18` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `4bdf85a5bc8b49a7a104626cda0d7687a65acf630529b5486b88f92a0d1160c1` |
| `getrandom` | `0.4.4` | `runtime (default/target)` | `MIT OR Apache-2.0` | `5f75376cdd048a779756122d303fbc591883b726d51683b0d6f681990d188f3f` |
| `half` | `2.7.1` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `6ea2d84b969582b4b1864a92dc5d27cd2b77b622a8d79306834f1be5ba20d84b` |
| `itertools` | `0.13.0` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `413ee7dfc52ee1a4949ceeb7dbc8a33f2d6c088194d9f922fb8318faf1f01186` |
| `itoa` | `1.0.19` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4` |
| `js-sys` | `0.3.107` | `runtime (opt wasm-js / build)` | `MIT OR Apache-2.0` | `8dc09d2154098bbf4ef54eab6b117a3c24cbbffe94046b16ee6d6d4510584d3a` |
| `libc` | `0.2.191` | `runtime (default/target)` | `MIT OR Apache-2.0` | `65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a` |
| `memchr` | `2.8.4` | `dev-only (criterion)` | `Unlicense OR MIT` | `4566d79b1fa17cb1520b5ec00f8d8865b2121b8e2e27a6ebbac504f45d86eb36` |
| `num-traits` | `0.2.19` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `071dfc062690e90b734c0b2273ce72ad0ffa95f0c74596bc250dcfd960262841` |
| `oorandom` | `11.1.5` | `dev-only (criterion)` | `MIT` | `d6790f58c7ff633d8771f42965289203411a5e5c68388703c06e14f24770b41e` |
| `page_size` | `0.6.0` | `dev-only (criterion)` | `MIT/Apache-2.0` | `30d5b2194ed13191c1999ae0704b7839fb18384fa22e49b57eeaa97d79ce40da` |
| `proc-macro2` | `1.0.107` | `runtime (opt wasm-js / build)` | `MIT OR Apache-2.0` | `985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9` |
| `quote` | `1.0.47` | `runtime (opt wasm-js / build)` | `MIT OR Apache-2.0` | `1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001` |
| `r-efi` | `7.2.0` | `runtime (default/target)` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | `985ede7b27e96936c369ba18787c9178af0ef38d130792fc88e936242a7071c4` |
| `rand_core` | `0.10.1` | `runtime (default/target)` | `MIT OR Apache-2.0` | `63b8176103e19a2643978565ca18b50549f6101881c443590420e4dc998a3c69` |
| `regex` | `1.13.2` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `9807af0e638c12e753aa1b4e601791bf2a8f71274023c8bbeec12fc149950857` |
| `regex-automata` | `0.4.19` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `41d60ef07df457506a0a1a2073112eb4aae5733dbd2813c3da77d1b0fd441158` |
| `regex-syntax` | `0.8.12` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `d902046e6a28a1e4c3cab97258a0ce11e994903f01c2d97a9447a0b3df85f4f6` |
| `rustversion` | `1.0.23` | `runtime (opt wasm-js / build)` | `MIT OR Apache-2.0` | `cf54715a573b99ac80df0bc206da022bcd442c974952c7b9720069370852e21f` |
| `same-file` | `1.0.6` | `dev-only (criterion)` | `Unlicense/MIT` | `93fc1dc3aaa9bfed95e02e6eadabb4baf7e3078b0bd1b4d7b6b0b68378900502` |
| `serde` | `1.0.230` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9` |
| `serde_core` | `1.0.230` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28` |
| `serde_derive` | `1.0.230` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e` |
| `serde_json` | `1.0.157` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc` |
| `shlex` | `2.0.1` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `f8fadd59c855ef2080decdef8ff161eb6661b86933c9d82e5ba29dc602a55aba` |
| `syn` | `2.0.119` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `872831b642d1a07999a962a351ed35b955ea2cfc8f3862091e2a240a84f17297` |
| `syn` | `3.0.10` | `runtime (opt wasm-js / build)` | `MIT OR Apache-2.0` | `4ae9ccbea3a7b0b09443036490c8f34a8b1b760fd345e5c0dae0aac718faea79` |
| `tinytemplate` | `1.2.1` | `dev-only (criterion)` | `Apache-2.0 OR MIT` | `be4d6b5f19ff7664e8c98d03e2139cb510db9b0a60b55f8e8709b689d939b6bc` |
| `unicode-ident` | `1.0.27` | `runtime (opt wasm-js / build)` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563` |
| `walkdir` | `2.5.1` | `dev-only (criterion)` | `Unlicense/MIT` | `b42e295b7452c4604982280d8586001fcad9b8b201cac67bca9771e7a7475403` |
| `wasm-bindgen` | `0.2.130` | `runtime (opt wasm-js / build)` | `MIT OR Apache-2.0` | `a0181c14ddd6c7b8b0b0132a5f1ea2f32be0d893cd3ea97b6e3b28886b8a3d1c` |
| `wasm-bindgen-macro` | `0.2.130` | `runtime (opt wasm-js / build)` | `MIT OR Apache-2.0` | `6e931a02a39abdbf66966fc35902b5ed58344750a70885bed4ebb3d8eaf28ed9` |
| `wasm-bindgen-macro-support` | `0.2.130` | `runtime (opt wasm-js / build)` | `MIT OR Apache-2.0` | `2ca4b54280e455bd831e33a6b8e734baf432fe63fbc35c42ac14ce67a043a53a` |
| `wasm-bindgen-shared` | `0.2.130` | `runtime (opt wasm-js / build)` | `MIT OR Apache-2.0` | `3b1f9c3798725016c6ee5f2f57869ec0831e8bbc0ab0310a86e787e97f41389e` |
| `winapi` | `0.3.9` | `dev-only (criterion)` | `MIT/Apache-2.0` | `5c839a674fcd7a98952e593242ea400abe93992746761e38641405d28b00f419` |
| `winapi-i686-pc-windows-gnu` | `0.4.0` | `dev-only (criterion)` | `MIT/Apache-2.0` | `ac3b87c63620426dd9b991e5ce0329eff545bccbbb34f3be09ff6fb6ab51b7b6` |
| `winapi-util` | `0.1.11` | `dev-only (criterion)` | `Unlicense OR MIT` | `c2a7b1c03c876122aa43f3020e6c3c3ee5c05081c9a00739faf7503aeba10d22` |
| `winapi-x86_64-pc-windows-gnu` | `0.4.0` | `dev-only (criterion)` | `MIT/Apache-2.0` | `712e227841d057c1ee1cd2fb22fa7e5a5461ae8e48fa2ca79ec42cfc1931183f` |
| `windows-link` | `0.2.1` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `f0805222e57f7521d6a62e36fa9163bc891acd422f971defe97d64e70d0a4fe5` |
| `windows-sys` | `0.61.2` | `dev-only (criterion)` | `MIT OR Apache-2.0` | `ae137229bcbd6cdf0f7b80a31df61766145077ddf49416a728b02cb3921ff3fc` |
| `zerocopy` | `0.8.66` | `dev-only (criterion)` | `BSD-2-Clause OR Apache-2.0 OR MIT` | `cba8a86aee14fc8cc6c208af60854b3d4ab7185a9a369a12c648faa2716ff42a` |
| `zerocopy-derive` | `0.8.66` | `dev-only (criterion)` | `BSD-2-Clause OR Apache-2.0 OR MIT` | `f89bca3b96ceb3cfcb4572790402f977442270d252b9a8504ebc258760c55f94` |
| `zeroize` | `1.9.2` | `runtime (default/target)` | `Apache-2.0 OR MIT` | `85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa` |
| `zmij` | `1.0.23` | `dev-only (criterion)` | `MIT` | `29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b` |

---

## 5. Unresolved Questions & Recommended External Review Scope

### 5.1 Open Technical & Design Questions for Reviewers

1. **Cryptographic Construction & Conditioning (`clathrate-core`)**:
   * **Q-CRYPTO-1 (`DRBG-01` Multi-Chunk `alpha` Semantics)**: When `dest.len() > MAX_CHUNK` and
     `!alpha.is_empty()`, `clathrate` absorbs `alpha` on chunk `0` and `&[]` (`tag = 170`) on
     continuation chunks `i >= 1`, whereas `leancrypto` and `CycloneCRYPTO` pass `alpha` on every
     sub-chunk. Confirm whether absorbing `alpha` once at request entry preserves all ToSC 2024
     compromise-resilience bounds and whether cross-library multi-chunk KAT compatibility with
     `leancrypto` is desired.
   * **Q-CRYPTO-2 (`COND-01` 2-Block Counter-Mode `SHA3-512` for `Xdrbg512`)**: For `Xdrbg256`
     (`64 B` seed), `EntropyAccumulator` emits `1` `SHA3-512` block (`n_out = 512`), whereas
     `Xdrbg512` `instantiate` (`128 B` seed) hashes the same absorbed transcript with trailing
     `le32(1)` and `le32(2)`. Review the multi-block conditional min-entropy bound of
     `SHA3-512(Transcript || 1) || SHA3-512(Transcript || 2)` ($c = 1024$ bits) vs replacing
     multi-block seed derivation with `SHAKE256` / `KMAC256` or two independent source transcripts.
   * **Q-CRYPTO-3 (`PRIM-02` / `DRBG-03` Non-FIPS `SHAKE512` Track)**: Evaluate whether `Xdrbg512`
     should remain enabled by default in `clathrate-core` / `clathrate-ffi` or move behind an
     explicit `non-fips-xdrbg512` Cargo feature flag prior to `1.0`.
   * **Q-CRYPTO-4 (`S3-F1`..`S3-F4` Post-Freeze API Hardening)**: Confirm post-freeze fixes for
     restricting `xdrbg_encode_tag` to a `Domain` enum (`S3-F1`), rejecting or widening `HealthConfig`
     when `e = 50` and `h_mbit >= 24,803` (`S3-F2`), monotone vs episode-scoped intermittent strike
     counting (`S3-F3`), and defense-in-depth zeroization of `dest` before `ensure_healthy()` in
     `MonitoredSource::pull_healthy_batch` (`S3-F4`).

2. **Entropy Sources & Hybrid Policy (`clathrate-sys` + `clathrate-core`)**:
   * **Q-ENT-1 (`COND-02` Split-Pool Quorum Redesign)**: Redesign `QuorumPolicy` and
     `EntropyAccumulator` so `strict_hybrid` enforces separate `min_nonphysical_entropy_mbit` and
     `min_physical_entropy_mbit` floors (preventing `OsEntropySource` from satisfying the entire
     credit target after `1` physical batch).
   * **Q-ENT-2 (`ENT-01` `CpuJitterSource` Extractor & Health Blindspot)**: Evaluate replacing
     `acc.rotate_left(1) ^ delta` (`S4-F2` bit cancellation) with a polynomial/LFSR or per-delta
     Keccak sponge conditioner, and address the period-25 deterministic rational-clock blindspot
     in `probe_timer_granularity` + `Sp90bHealthMonitor` (`S4-F3`).

3. **Systems, Memory Vaulting, Side Channels & FFI (`clathrate-sys` + `clathrate-ffi`)**:
   * **Q-SYS-1 (`S5-F1` Multithreaded `fork()` & `S5-F3` Sequential `global_reseed`)**: Audit
     `pthread_atfork` interaction when another thread holds a shard `Mutex` across `fork()` (or
     document/enforce `POSIX` async-signal-safe constraints) and review whether `global_reseed()`
     should acquire all 4 shard locks before reseeding.
   * **Q-SYS-2 (`SIDE-01` Binary Constant-Time & Stack Erasure)**: Extend `valgrind_timecop.c` to
     taint raw entropy inputs into `EntropyAccumulator` (`Sha3_512`, `S5-F5`), inspect emitted
     `aarch64` / `x86_64` / `thumbv7em` machine instructions for secret-dependent branches or
     variable-latency instructions, and evaluate transient stack-frame erasure after sponge calls.
   * **Q-SYS-3 (`S5-F2` Automated `cbindgen` Gate)**: Wire `cbindgen --verify` into CI so
     [`clathrate.h`](../clathrate-ffi/include/clathrate.h) cannot drift from `clathrate-ffi/src/lib.rs`.

### 5.2 Recommended External Engagement Scope

* **Workstream A — Cryptographic Design & Specification Review (`clathrate-core`)**: Review
  `KeccakSponge`, `XdrbgCore`, `EntropyAccumulator`, `Sp90bHealthMonitor`, and `rng.rs` (`~1,850`
  LOC, `#![no_std]`, `#![forbid(unsafe_code)]`) against FIPS 202, SP 800-90B, and ToSC 2024.
* **Workstream B — Entropy & Physical Noise Qualification (`clathrate-sys/src/sources.rs`)**:
  Stochastic modeling and multi-architecture (`x86_64` Intel/AMD, ARM64 Graviton/Apple, Linux/Windows)
  raw-noise characterization of `CpuJitterSource` and hardware `RDSEED`/`RNDRRS`.
* **Workstream C — Unsafe Systems, FFI & Binary Side-Channel Audit (`clathrate-sys` + `clathrate-ffi`)**:
  Audit all `unsafe` blocks in `platform.rs`, `secure_page.rs`, `sources.rs`, and `clathrate-ffi/src/lib.rs`,
  plus Linux hypervisor `/dev/vmgenid` snapshot testing, ThreadSanitizer, and LLVM assembly inspection.

---

## 6. Clean-Checkout Reproduction & External Tool/Hardware Requirements

### 6.1 Reproducing the Core Verification & Audit Package from a Fresh `git clone` Checkout

The commands below require only stable **Rust (`rustc`/`cargo >= 1.87`, verified on `1.100.1`)**,
**Git**, a system **C11/C++20 compiler (`clang` or `gcc`)**, and **Python `3.11+` linked against
OpenSSL `3.0+` (`hashlib.sha3_512` / `shake_256`)** — zero network downloads are needed when
Cargo's crate cache is populated or vendored (`--locked` enforced throughout):

```sh
# 1. Verify S8 audit package integrity (Cargo.lock, 41-file SHA-256 manifest,
#    18 per-claim dispositions, 5-row RB table, 7-standard table, row-bound S1-S8
#    snapshots & report hashes, 66-crate Cargo SBOM, finalized doc SHA-256 pins,
#    and all local Markdown links & anchors across all 15 .md files) + 32 self-tests:
python3 -BOO tools/s8_audit_verifier.py
python3 -BOO tools/s8_audit_verifier.py --self-test

# 2. Formatting, strict all-target Clippy, and Rustdoc with warnings denied:
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-deps

# 3. Full debug (with PYTHONOPTIMIZE=2), release, and standalone no-default-features tests
#    (includes NIST/OpenSSL differentials, 180k Decimal APT sweep, C11/C++17/C++20 ABI
#    consumers, fork divergence, S6 27-case & S7 24-case verifier self-tests = 65/65 tests):
PYTHONOPTIMIZE=2 cargo test --workspace --locked
cargo test --workspace --locked --release
cargo test --locked --no-default-features -p clathrate-core -p clathrate-sys -p clathrate-ffi

# 4. Benchmark target smoke check (96/96 benchmarks):
cargo test --locked -p clathrate-sys --bench rbg_vs_os
```

### 6.2 External Tools, Toolchains & Hardware Required for Specialized Checks

| Check / Sprint Deliverable | Required External Tooling or Hardware | Local Availability on `Mac15,6` (`S1`–`S8`) | Reproduction Entry Point |
| --- | --- | --- | --- |
| **Core S1–S3, S5 native, S6/S7 verifier self-tests & S8 package audit** | Stable `rustc >= 1.87`, `git`, `clang`/`clang++`, `python3 >= 3.11` with OpenSSL `_hashlib` | **Installed & verified** (reproduced via `git clone` in `s8_audit_bundle_v2/` and source export in `s8_audit_bundle/`) | Commands `1`–`4` in §6.1 above |
| **Miri UB checks (`S5`) & Rust ASan / `-Zbuild-std` cross Clippy (`thumbv7em`, `wasip2`, `wasm-js`)** | Rust nightly toolchain with `miri` and `rust-src` components (`RUSTC_BOOTSTRAP=1` for stable `-Zbuild-std` checks) | **Verified in S5** (`39/39` ASan, `16` Miri passes, `3/3` cross Clippy) | [`IMPLEMENTATION_ASSURANCE_S5_REPORT.md` §4](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md#4-reproduction) |
| **SP 800-90B non-IID / IID / restart raw-noise assessment (`S4`)** | Upstream C++ `usnistgov/SP800-90B_EntropyAssessment` `v1.1.8` (`68ed165f...`), `libdivsufsort`, `libbz2`, `jsoncpp`, OpenMP (`omp.h`) | **Built & archived** in `files/s4_audit_bundle/tools/` (`be89205f...`) | [`ENTROPY_ASSESSMENT_S4_REPORT.md` §6](./ENTROPY_ASSESSMENT_S4_REPORT.md#6-reproducible-commands--preserved-audit-evidence-v5-v6) & [`tools/s4_replay.py`](../tools/s4_replay.py) |
| **Empirical statistical batteries (`S6`: PractRand, TestU01, NIST STS)** | Unmodified `PractRand 0.94` (`3e6e52d8...`), `TestU01 1.2.3` (`bc1d1dd2...`), `NIST sts-2.1.2` (`0238d2f1...`) | **Built & archived** in `files/s6_audit_bundle/tools/` (`5b988e4d...`) | [`STATISTICAL_REGRESSION_S6_REPORT.md` §5](./STATISTICAL_REGRESSION_S6_REPORT.md#5-reproducibility--preserved-audit-bundle-315-verified-files) & [`tools/s6_statistical_runner.py`](../tools/s6_statistical_runner.py) |
| **Full 3-run Criterion & Mach RSS / Mach-O baseline (`S7`)** | macOS `size -m`, `strip -x`, Mach `task_info` (`clang`), `~10 min` quiet Apple Silicon host | **Executed & archived** in `files/s7_audit_bundle/` (`810a5c2b...`) | [`PERFORMANCE_BASELINE_S7_REPORT.md` §7](./PERFORMANCE_BASELINE_S7_REPORT.md#7-reproducibility--preserved-audit-bundle-5176-verified-files) & [`tools/s7_perf_runner.py`](../tools/s7_perf_runner.py) |
| **Linux `MADV_WIPEONFORK` / `MADV_DONTDUMP`, Valgrind Timecop (`SIDE-01`), & `/dev/vmgenid` (`VAULT-02`)** | Native Linux `x86_64` / `aarch64` kernel `>= 4.14`, `valgrind`, and `QEMU`/`Firecracker`/`Hyper-V` VM guest with `vmgenid` device | **Not available on macOS ARM64** (configured in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)) | Run `.github/workflows/ci.yml` + dedicated hypervisor snapshot-restore harness |
| **Windows `ProcessPrng` / `VirtualLock` & Hardware `RDSEED` / `FEAT_RNG` (`ENT-03`)** | Windows `x86_64` MSVC host; Intel/AMD `RDSEED` CPU; ARMv8.5-RNG (`RNDRRS`, e.g., Neoverse V1/V2) host; physical Cortex-M board | **Not available on `Mac15,6`** (`Apple M3 Pro` lacks `FEAT_RNG`) | Native `cargo test --workspace --locked` on target OS/silicon |
