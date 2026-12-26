# Post-S8 assurance status report (`RB-01`–`RB-05`)

[Documentation](../README.md) / [Assurance](README.md) / Post-S8 status

- **Report date**: `2026-12-26`
- **Baseline `main` revision**: `361f338` + `#22` Browser WASM runtime suite (through merged PRs `#3`, `#8`–`#16`, `#30`–`#32`, `#34`–`#39`, `#41`, and `#42`, closing `#4`–`#7`, `#17`, `#18`, `#21`, `#22`, `#26`, and `#33`, plus `#23` non-blocking macOS ARM64 workflow and `#24` opt-in `RDSEED`/`RNDRRS` compatibility workflow & recorded multi-OS `RDSEED` evidence)
- **Historical S8 composite snapshot**: `747352ee3390bc15a7aa1d4f4643a46cdf0e36cba2351548932f7028c36c659b` ([`S8.sha256`](S8.sha256))
- **Current root `Cargo.lock` SHA-256**: `815da0ff3e49a52d676963ffc250356abc219f1189a4443f2c63beb9343d911e` (post-S8 `libc` update, PR `#41`)
- **Overall status**: **Experimental — not production-certified; all five S8 release gates (`RB-01`–`RB-05`) remain open.** Post-S8 engineering added automated multi-OS, WASI Preview 2, and Headless Chromium Browser WASM CI, MSVC ABI consumers, isolated C `leancrypto` differential fuzzing, `keccak_f1600` disassembly inspection, conditioning Timecop checks, and a Linux QEMU `/dev/vmgenid` harness while preserving the frozen S8 core cryptographic and native OS implementation.

---

## 1. Purpose and Immutability Invariants

The Sprint 1–Sprint 8 reports ([`ASSURANCE_ROADMAP.md`](../ASSURANCE_ROADMAP.md),
[`SECURITY_CLAIMS_REGISTER.md`](../SECURITY_CLAIMS_REGISTER.md),
[`CONFORMANCE_S2_REPORT.md`](../CONFORMANCE_S2_REPORT.md)–[`PERFORMANCE_BASELINE_S7_REPORT.md`](../PERFORMANCE_BASELINE_S7_REPORT.md),
and [`AUDIT_PACKAGE_S8.md`](../AUDIT_PACKAGE_S8.md)) are **frozen historical records** of the
initial `v0.1.0` local assurance campaign on Apple Silicon (`Mac15,6`, `aarch64-apple-darwin`).
They are SHA-256-pinned in [`S8.sha256`](S8.sha256) and enforced by
[`s8_audit_verifier.py`](../../tools/s8_audit_verifier.py) (`43` positive/negative regressions,
with any reviewed GitHub Markdown/MathML escape fixes explicitly pinned in
`DOCUMENTED_SOURCE_PINS` while [`S8.sha256`](S8.sha256) preserves the original S8 digests)
so historical findings are never retroactively edited.

This document reconciles what has been verified on `main` **after** S8 (`#4`, `#5`, `#6`, `#7`,
and their hardening follow-ups) against the five S8 release gates (`RB-01`–`RB-05`), what remains
unverified, and which open issues track the remaining work:

1. **Frozen production logic**: Non-WASI production Rust and C ABI implementation logic in
   [`clathrate-core/src/`](../../clathrate-core/src), [`clathrate-sys/src/`](../../clathrate-sys/src),
   [`clathrate-ffi/src/lib.rs`](../../clathrate-ffi/src/lib.rs), and
   [`clathrate.h`](../../clathrate-ffi/include/clathrate.h), together with root
   [`Cargo.toml`](../../Cargo.toml) dependency declarations, retain the S8 implementation
   and requirements. Two narrow post-S8 updates are recorded in `DOCUMENTED_SOURCE_PINS`
   while [`S8.sha256`](S8.sha256) remains untouched: (a) root [`Cargo.lock`](../../Cargo.lock)
   now resolves `libc` to `0.2.192` rather than `0.2.191` (`#41`; see the
   [dependency policy](../dependency-policy.md)), and (b) on `wasm32` WASI only,
   `OsPlatform::execution_context_token()` in [`platform.rs`](../../clathrate-sys/src/platform.rs)
   now returns `[0u8; 24]` (matching `wasm32-unknown-unknown`) instead of hashing a
   stack-local variable address whose call-depth variance forced spurious DRBG
   re-instantiation on every `generate()` call (`#21`). Historical S8 results cover the
   original snapshot only.
2. **No silent claim promotion or premature gate closure**: All five S8 release gates
   (`RB-01`–`RB-05`) remain **open**, and formal claim dispositions in
   [`SECURITY_CLAIMS_REGISTER.md`](../SECURITY_CLAIMS_REGISTER.md) remain at their S8 values until
   every requirement of the governing release gate is satisfied.

---

## 2. Summary of Post-S8 Changes

| Issue / Scope | Merged PR(s), `main` Commits & Verified CI Runs | Harnesses & Tooling Added or Hardened | Primary Gate(s) & Claim(s) Addressed |
| --- | --- | --- | --- |
| **S9 maintenance & MSRV** | PR `#3` (`6dff0e4`; [run `50517532398`](https://github.com/mutedloop/clathrate/actions/runs/50517532398)) | SHA-pinned GitHub Actions, dedicated `Rust 1.87.0` MSRV job, `publish = false` enforcement, Dependabot `.github/` compatibility | Repository integrity & [`s8_audit_verifier.py`](../../tools/s8_audit_verifier.py) |
| **`#4` — Native Windows MSVC C/C++ ABI** | PR `#8` (`6a8dcd7`; [run `50655010295`](https://github.com/mutedloop/clathrate/actions/runs/50655010295)) | Extended [`c_abi_smoke.rs`](../../clathrate-ffi/tests/c_abi_smoke.rs) and [`ffi_lifecycle_and_cpp_abi.rs`](../../clathrate-ffi/tests/ffi_lifecycle_and_cpp_abi.rs) to compile and execute native MSVC `cl.exe` C11, C++17, and C++20 consumers against both `clathrate.lib` (`staticlib`) and `clathrate.dll.lib` + `clathrate.dll` (`cdylib`), including abort-path exit status checks | `RB-04` (`ABI-01`, `ENT-02`, `VAULT-01`) |
| **`#7` — Conditioning Timecop & `keccak_f1600` disassembly audit** | PR `#9` (`db73e42`), PR `#10` (`33c8b52`; [run `50739889190`](https://github.com/mutedloop/clathrate/actions/runs/50739889190)) | Extended [`valgrind_timecop.c`](../../clathrate-ffi/tests/valgrind_timecop.c); added [`valgrind_timecop_conditioning.rs`](../../clathrate-ffi/tests/valgrind_timecop_conditioning.rs) tainting `Sha3_512`, `EntropyAccumulator` (`64 B` and `128 B` counter-mode), `Xdrbg*`, and vaulted `ClathrateRbg*` (`S5-F5`); added [`keccak_asm_audit.py`](../../tools/keccak_asm_audit.py) (`16` `-BOO` self-tests) auditing `x86_64`, `aarch64`, and `thumbv7em-none-eabihf` release object code; enforced presence of all `DOCUMENTED_SOURCE_PINS` files | `RB-05` (`SIDE-01`) |
| **`#5` — Isolated C `leancrypto` differential & `libFuzzer` suite** | PR `#11` (`fbe7f0d`), PR `#12` (`b8b46ce`), PR `#13` (`39e296c`; [run `50756186250`](https://github.com/mutedloop/clathrate/actions/runs/50756186250)) | Added isolated out-of-workspace [`fuzz/`](../../fuzz/README.md) crate pinning all `91` transitive C/header/template files of `smuellerdd/leancrypto` (`ae226383c455`) by SHA-256 inside `OUT_DIR`, compiling with C + Rust ASan and `libFuzzer` on Linux `x86_64` across `sponges_chunked`, `xdrbg_single_chunk`, and `xdrbg_multichunk_alpha`, plus deterministic conformance/errno/zero-length tests ([`differential_conformance.rs`](../../fuzz/tests/differential_conformance.rs)) | `RB-05` (`PRIM-02`, `DRBG-01`, `DRBG-03`) |
| **`#6` — Live Linux QEMU `-device vmgenid` snapshot-restore harness** | PR `#14` (`9d33412`), PR `#16` (`8a4240b`; [run `50818962890`](https://github.com/mutedloop/clathrate/actions/runs/50818962890)) | Added [`qemu_vmgenid_runner.py`](../../tools/qemu_vmgenid_runner.py) (`17` `-BOO` self-tests, transient guest RAM cleanup, strict hex/counter/control validation) and [`vmgenid_snapshot_probe.rs`](../../clathrate-sys/tests/vmgenid_snapshot_probe.rs); switched required macOS CI leg to `macos-26-intel` to eliminate hosted ARM64 runner queue timeouts; enforced all `10` CI checks in `main` branch protection | `RB-03` (`VAULT-02`), `RB-04` |
| **`#17` — Post-S8 status report & platform matrix** | PR `#30` (`30971e1`; [run `50841650340`](https://github.com/mutedloop/clathrate/actions/runs/50841650340)) | Added [`POST_S8_ASSURANCE_STATUS.md`](POST_S8_ASSURANCE_STATUS.md) and split native vs cross-compiled target evidence in [`reference.md`](../reference.md) | `RB-01`–`RB-05` documentation clarity |
| **`#18` & `#33` — Native Linux ARM64 CI & `FEAT_RNG` underflow tests** | PR `#31` (`ce56f88`; [run `50846432164`](https://github.com/mutedloop/clathrate/actions/runs/50846432164)), PR `#32` (`acc73ae`), PR `#34` (`85a78ac`; [run `50988693239`](https://github.com/mutedloop/clathrate/actions/runs/50988693239)) | Added required `Test & Lint (ubuntu-24.04-arm)` check across GitHub's heterogeneous `Linux 7.0.0-1020-azure aarch64` pool (`4 KiB` pages, exercising both non-`FEAT_RNG` SKUs and ARMv8.5 `rng` SKUs) running native `aarch64-unknown-linux-gnu` Clippy, debug/release workspace tests (`SYS_getrandom`, `SecurePageBox`, `fork()`, `gcc`/`g++` C11 and C++17/C++20 `staticlib` ASan+UBSan & `libclathrate.so` ABI), `--no-default-features`, `check_examples.sh`, and deterministic C `leancrypto` differential tests; hardened [`entropy_source_model.rs`](../../clathrate-sys/tests/entropy_source_model.rs) for architectural `RNDRRS` (`PSTATE.Z = 1`) / `RDSEED` (`CF = 0`) transient reseed underflow (`11` required checks on `main`) | `RB-04` (`ENT-02`, `ENT-03`, `VAULT-01`, `ABI-01`) |
| **`#23` — Non-blocking macOS ARM64 workflow** | PR `#35` (`d23ee8c`; [run `51041262443`](https://github.com/mutedloop/clathrate/actions/runs/51041262443); `RUNNER_ALLOCATION_FAILURE` verified on [run `51041338498`](https://github.com/mutedloop/clathrate/actions/runs/51041338498); prior hosted `macos-15` [run `50756186250`](https://github.com/mutedloop/clathrate/actions/runs/50756186250)) | Added daily scheduled and manually dispatchable GitHub-hosted Apple Silicon workflow ([`macos-arm64.yml`](../../.github/workflows/macos-arm64.yml)) on reviewed `main` code, recording native `Darwin arm64` / `aarch64-apple-darwin` (`proc_translated=0`), running locked workspace Clippy, debug/release tests, `--no-default-features`, `check_examples.sh`, and deterministic C `leancrypto` differential tests, and classifying `RUNNER_ALLOCATION_FAILURE` separately from `TEST_OR_BUILD_FAILURE` while keeping `macos-26-intel` required | `RB-04` (`ENT-02`, `VAULT-01`, `ABI-01`) |
| **`#26` — Automated dependency advisory & license policy checks** | PR `#36` (`1a9dab3`), PR `#37` (`5c4fdaf`), PR `#38` (`a9ba42d`; [CI run `51218956633`](https://github.com/mutedloop/clathrate/actions/runs/51218956633), [policy run `51218956402`](https://github.com/mutedloop/clathrate/actions/runs/51218956402)) | Added required 12th check (`Advisories, Licenses & Pinned Sources (root + fuzz)` in [`dependency-audit.yml`](../../.github/workflows/dependency-audit.yml)) plus daily `06:17 UTC` schedule auditing `Cargo.lock` (`66` crates) and `fuzz/Cargo.lock` (`13` crates) via SHA-256-verified `cargo-deny 0.22.3` (archive + cached binary) and [`dependency_policy_audit.py`](../../tools/dependency_policy_audit.py) (`27` static / `30` live `-BOO` synthetic fixtures with nested active-exception coverage), enforcing workspace-isolated `deny.toml` rendering, strict `type`/`diagnostic`/`log`/`summary` JSONL validation, lockfile immutability, `<= 90`-day `@owner`/issue/rationale exception bijection, and `leancrypto` C (`BSD-3-Clause` on `89` files + `BSD-2-Clause` on `hash/src/hash.c` & `hash/src/hash_alg_status.c`) provenance | Supply-chain & licensing integrity (`SBOM`, `12` required checks on `main`) |
| **`#24` — Opt-in native `RDSEED` & `RNDRRS` compatibility suite** | PR `#39` (`3f4c24f`; [CI run `51268548160`](https://github.com/mutedloop/clathrate/actions/runs/51268548160); live `hardware-rng.yml` [run `51276532649`](https://github.com/mutedloop/clathrate/actions/runs/51276532649) & 4-OS [run `51277187410`](https://github.com/mutedloop/clathrate/actions/runs/51277187410)) | Added [`hardware_rng_compatibility.rs`](../../clathrate-sys/tests/hardware_rng_compatibility.rs), [`hw_rng_compat_runner.py`](../../tools/hw_rng_compat_runner.py) (`8` `-BOO` suites enforcing cross-run/commit/target/64-bit attribution and zero-echo redaction), and opt-in [`hardware-rng.yml`](../../.github/workflows/hardware-rng.yml); verified `x86_64 RDSEED` **`PASS`** (`32/32` `8 B` debug/release, `ok_16`, `ok_8_trailing_preserved`, `MonitoredSource` `healthy`) across **Linux** (`AMD EPYC 7763`), **Windows Server 2025** (`AMD64 Family 25`), and **macOS** (`Intel Core i7-8700B`), plus **`UNSUPPORTED`** negative-path contracts on **Linux ARM64** (`ARM Neoverse N2 0xd49`) and local **macOS ARM64** (`Apple M3 Pro`), keeping `#24` open for a dedicated `ARM64 FEAT_RNG` `PASS` capture | `RB-04` (`ENT-03` functional compatibility; physical lab qualification remains open) |
| **`#41` — `libc` `0.2.191` -> `0.2.192` lockfile update** | PR `#41` (`8fa43eb`; [CI run `51942481750`](https://github.com/mutedloop/clathrate/actions/runs/51942481750), [policy run `51942481822`](https://github.com/mutedloop/clathrate/actions/runs/51942481822)) | Updated root [`Cargo.lock`](../../Cargo.lock) (`815da0ff...`) and post-S8 SBOM delta check in [`s8_audit_verifier.py`](../../tools/s8_audit_verifier.py) and [`dependency_policy_audit.py`](../../tools/dependency_policy_audit.py) while keeping [`AUDIT_PACKAGE_S8.md`](../AUDIT_PACKAGE_S8.md) and [`S8.sha256`](S8.sha256) frozen | Supply-chain & lockfile pin integrity |
| **`#21` — WASI Preview 2 (`wasm32-wasip2`) runtime integration tests** | PR `#42` (`361f338`; [CI run `51968614410`](https://github.com/mutedloop/clathrate/actions/runs/51968614410)) | Added [`wasi_preview2_runtime.rs`](../../clathrate-ffi/tests/wasi_preview2_runtime.rs) and [`wasi_preview2_runner.py`](../../tools/wasi_preview2_runner.py) (`18` `-BOO` self-tests) executing locked `(debug \| release) x (rand-core \| --no-default-features)` `wasm32-wasip2` components inside SHA-256-verified Wasmtime `v52.0.1` (plus live `abort_oqs_null` Wasm `unreachable` trap verification); fixed WASI `OsPlatform::execution_context_token()` in [`platform.rs`](../../clathrate-sys/src/platform.rs) to return `[0u8; 24]` so call-stack depth changes no longer force per-call DRBG re-instantiation | `RB-04` (`ENT-02`, `VAULT-01`, `ABI-01`) |
| **`#22` — Browser WASM (`wasm32-unknown-unknown` + `wasm-js`) runtime integration tests** | `#22` (`Bare-Metal no_std & WASM Targets` in [`ci.yml`](../../.github/workflows/ci.yml)) | Added [`browser_wasm_runtime.rs`](../../clathrate-ffi/tests/browser_wasm_runtime.rs) and [`browser_wasm_runner.py`](../../tools/browser_wasm_runner.py) (`21` `-BOO` self-tests) binding all 4 `(debug \| release) x (rand-core \| --no-default-features)` `--features wasm-js` consumer configurations plus standalone `cdylib` `clathrate.wasm` via SHA-256-verified `wasm-bindgen 0.2.130 --target web` and executing 9 isolated browser-context scenarios per leg inside Headless Chromium `161.0.8219.4` (`playwright-core 1.66.1`, `chromium-headless-shell v1260`), covering `WebAssembly.instantiateStreaming`, sentinel-guarded draws up to `65,600 B`, direct JS linear-memory `clathrate_*` calls, controlled missing/throwing/mid-session-degraded WebCrypto fixtures, pre-abort zeroization + V8 `WebAssembly.RuntimeError: unreachable` stack checks, and negative HTTP-404 load rejection | `RB-04` (`ENT-02`, `VAULT-01`, `ABI-01`) |

---

## 3. Release Gate Reconciliation (`RB-01`–`RB-05`)

All five S8 release gates remain **open** as of `361f338` + `#22`; the table below distinguishes newly
verified technical evidence from remaining qualification and review requirements.

| Gate ID | S8 Baseline Status | Current Post-S8 Status (`361f338` + `#22`) | Post-S8 Evidence Added | Remaining Limitations & Next Steps |
| --- | --- | --- | --- | --- |
| **`RB-01` (`ENT-01`)** | **Open release blocker** (`CpuJitterSource` `500 mbit/u64` physical min-entropy unverified) | **Open release blocker** (unchanged) | None — [`sources.rs`](../../clathrate-sys/src/sources.rs) remains frozen at S8. | `CpuJitterSource` has no stochastic physical noise model, dropped below `0.500 b` under macOS Background QoS (`H_r = 0.470`), exhibits `rotl(1) ^ delta` bit cancellation (`S4-F2`), and has `0` SP 800-90B captures on Linux/Windows/`x86_64`. **Next step**: `#19` (define a conservative `0`-credit policy for unqualified CPU jitter). |
| **`RB-02` (`COND-02`)** | **Open release blocker — unconditional claim withdrawn** (`strict_hybrid` compromised-OS resistance) | **Open release blocker — unconditional claim remains withdrawn** | [`valgrind_timecop_conditioning.rs`](../../clathrate-ffi/tests/valgrind_timecop_conditioning.rs) (`#7`) verified constant-time Memcheck taint propagation through `EntropyAccumulator`, but did not alter credit accounting. | `EntropyAccumulator` pools `NonPhysical` and `Physical` millibits into a single sum (`S4-F5`/`V2`); `OsEntropySource` supplies `480,000 mbit` in Round `0` and pulls only `1` jitter batch (`4.0` nominal bits). **Next step**: `#20` (define explicit trust and separated quorum requirements for `strict_hybrid`). |
| **`RB-03` (`VAULT-02`)** | **Open release blocker** (`0` live hypervisor tests; Linux `/dev/vmgenid` only) | **Open release blocker — mechanism proven on QEMU + `/dev/vmgenid` bridge; stock-kernel & cross-OS gate remains open** | `#6` (`#14`, `#16`): live Linux `x86_64` QEMU `-device vmgenid` QMP `migrate` / `-incoming defer` campaign verifies `2` unchanged-GUID negative controls (`reseed_count == 1`, identical deterministic draws) and `2` distinct-GUID siblings (`PID` unchanged, pre-draw `execution_context_token()` rotation after settling, `reseed_count: 1 -> 2`, pairwise divergent `ClathrateRbg256`, `ClathrateRbg512`, `global_fill_with_alpha`, and `global_fill` outputs). | **QEMU bridge vs stock Linux**: Mainline Linux `drivers/virt/vmgenid.c` (5.18+) consumes `VM_Gen_Counter` internally (`add_vmfork_randomness`) **without** exposing `/dev/vmgenid` (Amazon Linux exposes 4-byte `/dev/sysgenid`); our QEMU test loads a minimal guest `miscdevice` module (`clathrate_vmgenid_dev.ko`) to expose `/dev/vmgenid`. Stock Linux, macOS, Windows, WASM, and bare-metal still require explicit caller reseeding on restore. **Next steps**: `#15` (post-`0.1` stock-Linux restore detection design) and `#29`. |
| **`RB-04` (Multi-OS & Silicon Execution)** | **Open qualification gate** (macOS ARM64 local execution only; CI unrun) | **Open qualification gate — narrowed (Linux `x86_64`, Linux `ARM64`, Windows `x86_64` MSVC, macOS `x86_64`, WASI Preview 2 `wasm32-wasip2`, and Headless Chromium Browser WASM `wasm32-unknown-unknown + wasm-js` required CI + non-blocking macOS `ARM64` workflow active; MCU/ARM64-HW-RNG/Linux-page-flag gaps remain)** | Required 11-job GitHub Actions CI on `main` runs native `Linux x86_64` (locked debug/release workspace tests, `--no-default-features`, nightly Rust ASan, Valgrind, QEMU, `leancrypto` `libFuzzer`+ASan, MSRV `1.87.0`), `WASI Preview 2` (`wasm32-wasip2` under SHA-256-verified Wasmtime `v52.0.1` via `#21`), `Browser WASM` (`wasm32-unknown-unknown + wasm-js` bound with SHA-256-verified `wasm-bindgen 0.2.130` and executed in Headless Chromium `161.0.8219.4` including WebCrypto failure/recovery fixtures via `#22`), native `Linux ARM64` (`ubuntu-24.04-arm`, observed `4 KiB`-page VM, locked debug/release workspace tests + C11 and C++17/C++20 `staticlib` ASan+UBSan & `libclathrate.so` ABI + deterministic `leancrypto` differential via `#18`/`#33`), native `Windows x86_64` MSVC (locked workspace tests + C11/C++17/C++20 `staticlib`/`DLL` ABI via `#4`/`#8`), and native `macOS x86_64` (`macos-26-intel`, locked workspace tests), supplemented by scheduled/`workflow_dispatch` native `macOS ARM64` ([`macos-arm64.yml`](../../.github/workflows/macos-arm64.yml), `#23`) and 3-OS `x86_64 RDSEED` `PASS` runs (`#24`). | Hosted runner VM characteristics (`4 KiB` Linux ARM64 pages, CPU flags, Apple Silicon queue capacity) are observed rather than guaranteed (`16 KiB`/`64 KiB`-page Linux ARM64 kernels unverified); non-Chromium browser engines (Firefox/WebKit) and `+atomics` worker builds, dedicated `ARM64 FEAT_RNG` (`RNDRRS`) silicon `PASS` (`#24`), dedicated Linux `mlock`/`MADV_DONTDUMP`/`MADV_WIPEONFORK` assertions (`#25`), Android runtime, and Cortex-M4F hardware execution remain open. |
| **`RB-05` (External Crypto & Side-Channel Audit)** | **Open external audit gate** (`leancrypto` not linked; `Sha3_512` untainted in Timecop; machine code unaudited; no third-party review) | **Open external audit gate — local differential & binary-hygiene prerequisites completed; independent external review remains open** | `#5` (`#11`–`#13`): isolated C `leancrypto` (`ae226383c455`) differential + Linux `x86_64` `libFuzzer` + ASan suite (`sponges_chunked`, `xdrbg_single_chunk`, `xdrbg_multichunk_alpha`). `#7` (`#9`–`#10`): Linux `x86_64` Valgrind Memcheck Timecop extended to `Sha3_512` & `EntropyAccumulator` (`S5-F5` closed) + `keccak_f1600` disassembly audit on `x86_64`, `aarch64`, and `thumbv7em-none-eabihf`. | Independent third-party cryptanalysis of `XDRBG`, non-FIPS `Xdrbg512`/`SHAKE512`, 2-block counter-mode `SHA3-512` conditioning, and the multi-chunk `\|alpha\| > 0` single-absorption convention remains unperformed. Static `keccak_f1600` inspection and Linux `x86_64` Memcheck do not prove full-binary stack/register spill erasure or silicon power/EM/microarchitectural constant-time behavior. |

### 3.1 `RB-03` / `VAULT-02` Detail: QEMU `/dev/vmgenid` Bridge vs Stock Linux Kernels

During `#6` investigation and implementation ([`qemu_vmgenid_runner.py`](../../tools/qemu_vmgenid_runner.py)
and [`vmgenid_snapshot_probe.rs`](../../clathrate-sys/tests/vmgenid_snapshot_probe.rs)), two
distinct facts were established that reviewers and integrators must keep separate:

1. **Clathrate's userspace `/dev/vmgenid` polling works as designed when `/dev/vmgenid` is present**:
   - Inside a live `qemu-system-x86_64 -device vmgenid` Linux VM where a minimal guest kernel
     module (`clathrate_vmgenid_dev.ko`) maps QEMU's 16-byte little-endian `VM_Gen_Counter` ACPI
     physical address (`VGIA + 0x28`) into a read-only `MAP_SHARED` page at `/dev/vmgenid`,
     `OsPlatform::execution_context_token()` observes the rotated 16-byte GUID on its first sample
     after settling (`200 ms` host wait before sending `RESUME` + `50 ms` guest settle sleep,
     without reopening `/dev/vmgenid`) and automatically triggers `VaultedDrbg` re-instantiation
     (`reseed_count: 1 -> 2`) and stream divergence across `ClathrateRbg256`, `ClathrateRbg512`,
     `global_fill_with_alpha`, and `global_fill` without a PID change.
   - Two unchanged-GUID negative-control restores from the same guest RAM snapshot confirm the
     test cannot pass trivially: when the GUID does not rotate, `reseed_count` stays `1` and
     explicit non-empty `alpha` draws remain byte-for-byte identical across clones.
   - Because the harness waits `200 ms` + `50 ms` before sampling, it verifies pre-draw rotation
     after settling rather than bounding interrupt/timer notification latency.
2. **Stock mainline Linux kernels do NOT expose `/dev/vmgenid` to userspace**:
   - Upstream Linux `drivers/virt/vmgenid.c` (merged in Linux 5.18) binds `QEMUVGID` /
     `VM_Gen_Counter` and feeds generation changes into the kernel RNG (`add_vmfork_randomness`),
     helping `getrandom(2)` after restore, **without** creating `/dev/vmgenid`. Amazon Linux
     kernels instead expose a 4-byte generation counter at `/dev/sysgenid` (`u32` read/poll/mmap),
     which has a different path and size from Clathrate's 16-byte `/dev/vmgenid` contract.
   - Therefore, on stock Ubuntu/Debian/Fedora/RHEL/Arch Linux kernels — just as on macOS, Windows,
     WASM, and bare-metal — `OsPlatform::execution_context_token()` falls back to `[0u8; 16]` for
     the VM-ID slot and **does not** automatically detect VM snapshot restore. Applications on
     those platforms must continue to treat VM snapshot restore as an explicit reseed boundary
     (`reseed_with_alpha` / `generate_pr`) until post-`0.1` kernel notification support (`#15`) is
     implemented.

### 3.2 `RB-05` Detail: C `leancrypto` Differential Characterization (`#5`) and Side-Channel Scope (`#7`)

- **C `leancrypto` differential & `libFuzzer` (`#5`)**:
  - Directly links Stephan Müller's C `leancrypto` at commit `ae226383c455` (`91` SHA-256-pinned
    files) in an out-of-workspace [`fuzz/`](../../fuzz/README.md) package, closing the S2 local
    differential gap for `Shake512` (`PRIM-02`) and single-chunk `Xdrbg256`/`Xdrbg512`
    (`DRBG-01`, `DRBG-03`).
  - Characterizes two exact edge-case behavioral differences between `clathrate-core` and C
    `leancrypto`:
    1. **Multi-chunk `generate` (`|dest| > maxout`) with non-empty `alpha` (`1 <= |alpha| <= 84`)**:
       both implementations match byte-for-byte on chunk `0` (`[..maxout]`) and across all chunks
       when `|alpha| == 0`. When `|dest| > maxout` and `|alpha| > 0`, `clathrate-core` absorbs
       `alpha` once on chunk `0` and `&[]` on continuation chunks `i >= 1`, whereas C `leancrypto`
       repeats `alpha` on every sub-chunk (`DRBG-01` external-review item).
    2. **Zero-length `generate(&mut [], alpha)`**: `clathrate-core` ratchets internal state `V`
       per ToSC 2024 Algorithm 2 (`l = 0`), whereas C `leancrypto` (`while (outlen)`) returns `0`
       without advancing `V`.
- **Valgrind Timecop & `keccak_f1600` disassembly (`#7`)**:
  - Closes `S5-F5` by poisoning raw entropy source frames entering `Sha3_512` and
    `EntropyAccumulator` (`64 B` single-block and `128 B` 2-block counter-mode) under Linux
    `x86_64` Valgrind Memcheck (`0` secret-dependent branch or address errors).
  - Audits release `keccak_f1600` machine code on `x86_64-unknown-linux-gnu` (`1` public 24-round
    loop branch), `aarch64-unknown-linux-gnu` (`1` public 24-round loop branch), and
    `thumbv7em-none-eabihf` (`1` outer round back-edge + `2` inner `Rho + Pi` back-edges and `12`
    `it ne; movne` instructions predicated solely on public `RHO[t] & 0x20`).

---

## 4. Claim-by-Claim Evidence Delta (`PRIM-01`–`ABI-01`)

| Claim ID | Frozen S8 Register Disposition | Post-S8 Technical Delta on `main` (`361f338` + `#22`) | Open Issues / Remaining Gate |
| --- | --- | --- | --- |
| **`PRIM-01`** | `Supported (scoped)` | Added C `leancrypto` chunked streaming differential tests on Linux `x86_64` & `ARM64` CI (plus `libFuzzer` + ASan campaigns on Linux `x86_64`, `#5`); workspace NIST/CAVS/OpenSSL conformance tests now execute natively across Linux `x86_64` & `ARM64`, macOS `x86_64`, and Windows `x86_64` CI. | Scoped to byte-oriented API; not CAVP/FIPS 140-3 validated. |
| **`PRIM-02`** | `Qualified (non-FIPS; pending external C differential)` | **Local C differential gap closed** via direct `lc_shake512` deterministic differential tests on Linux `x86_64` & `ARM64` CI and `libFuzzer` + ASan campaigns on Linux `x86_64` (`#5`). Remains non-FIPS. | `RB-05` external review (`#29`). |
| **`DRBG-01`** | `Qualified (multi-chunk alpha > 0 convention pending external review)` | Verified single-chunk parity, `0`-byte ratchet difference, and decomposed multi-chunk `alpha` equivalence against C `leancrypto` (`#5`: deterministic suite on Linux `x86_64` & `ARM64`; `libFuzzer` + ASan on Linux `x86_64`). | `RB-05` external cryptanalysis of multi-chunk `alpha` convention. |
| **`DRBG-02`** | `Qualified (scoped to Category 5 / 128-bit Grover reseed bound; pending external review)` | Unchanged mathematical scope; lifecycle & counter checks now run across Linux `x86_64` & `ARM64`, macOS `x86_64`, and Windows `x86_64` CI. | `RB-05` external cryptographic review; depends on seed entropy (`ENT-01`–`ENT-03`). |
| **`DRBG-03`** | `Pending external review (non-FIPS experimental track)` | **Local C `leancrypto` `XDRBG-512` differential gap closed** (`#5`: deterministic suite on Linux `x86_64` & `ARM64`; `libFuzzer` + ASan on Linux `x86_64`); non-FIPS `SHAKE512` and 2-block `SHA3-512` seed expansion still await independent cryptanalysis. | `RB-05` external cryptanalysis (`#29`). |
| **`DRBG-04`** | `Supported (scoped; S3-F1 & register/stack spill caveats)` | `0`-byte `generate` state ratchet explicitly cross-checked against C `leancrypto` (`#5`); register/stack spill caveat unchanged. | `RB-05` binary stack/spill review. |
| **`DRBG-05`** | `Qualified (requires fresh uncompromised entropy on reseed / generate_pr)` | `generate_pr` / `reseed` lifecycle tests run across Linux `x86_64` & `ARM64`, macOS `x86_64`, and Windows `x86_64` CI; VM-restore automatic re-instantiation is exercised **only** on Linux `x86_64` QEMU `-device vmgenid` with the guest `/dev/vmgenid` bridge (`#6`), not on stock Linux, macOS, or Windows. | Depends on uncompromised entropy (`RB-01`, `RB-02`, `#19`, `#20`) and caller restore hooks where `/dev/vmgenid` is absent (`#15`). |
| **`COND-01`** | `Qualified (pending external cryptographic composition review)` | `EntropyAccumulator` (`64 B` & `128 B` counter-mode) verified free of Memcheck secret-dependent branches/loads under Linux `x86_64` Valgrind Timecop (`#7`). | `RB-05` external review of 2-block `SHA3-512` counter-mode KDF. |
| **`COND-02`** | `Withdrawn (release blocker for compromised-OS hybrid claims)` | Unchanged — unconditional compromised-OS hybrid claim remains **withdrawn**. | `RB-02`, `#19`, `#20`. |
| **`HLTH-01`** | `Qualified (S3-F2..S3-F4, S3 V1, S4-F3 limits)` | Executed natively across Linux `x86_64` & `ARM64`, macOS `x86_64`, and Windows `x86_64` CI; Timecop declassification boundary documented (`#7`). | Documented SP 800-90B monitor caveats stand. |
| **`ENT-01`** | `Unverified (release blocker for physical-entropy & ESV claims)` | Unchanged — `CpuJitterSource` `500 mbit/u64` physical credit remains **unverified**. | `RB-01`, `#19`. |
| **`ENT-02`** | `Qualified (platform CSPRNG trust assumption; macOS runtime only)` | Native, WASI, and Browser WebCrypto CSPRNG paths now execute in required CI on **Linux `x86_64` & `ARM64`** (`SYS_getrandom`), **Windows `x86_64`** (`ProcessPrng`), **macOS `x86_64`** (`getentropy`), **WASI Preview 2 `wasm32-wasip2`** (`wasi:random/random` under Wasmtime `v52.0.1`, `#21`), and **Browser WASM `wasm32-unknown-unknown + wasm-js`** (`globalThis.crypto.getRandomValues` + missing/throwing/mid-session-fault error contracts in Headless Chromium `161.0.8219.4`, `#22`), plus non-blocking scheduled/`workflow_dispatch` **macOS `ARM64`** ([`macos-arm64.yml`](../../.github/workflows/macos-arm64.yml), `#23`) alongside local **macOS `ARM64`**. | Non-Chromium browser engines (Firefox/WebKit) & platform CSPRNG trust assumption. |
| **`ENT-03`** | `Pending external review (hardware lab required)` | [`hardware-rng.yml`](../../.github/workflows/hardware-rng.yml) (`#24`, [run `51276532649`](https://github.com/mutedloop/clathrate/actions/runs/51276532649) & [run `51277187410`](https://github.com/mutedloop/clathrate/actions/runs/51277187410)) verified `x86_64 RDSEED` **`PASS`** (`32/32` `8 B` debug/release, `ok_16`, `ok_8_trailing_preserved`, `MonitoredSource` `healthy`) across Linux (`AMD EPYC 7763`), Windows Server 2025 (`AMD64 Family 25`), and macOS (`Intel Core i7-8700B`), and **`UNSUPPORTED`** negative-path zeroization on Linux ARM64 (`ARM Neoverse N2 0xd49`) and local Apple M3 Pro (alongside prior live `FEAT_RNG` `RNDRRS` reads/underflow in `#33`), with zero raw output and no inferred entropy credit; dedicated `ARM64 FEAT_RNG` `PASS` report and physical entropy lab qualification remain open. | `RB-04`, `#24` (awaiting `ARM64 FEAT_RNG` `PASS` run). |
| **`VAULT-01`** | `Qualified (macOS single-threaded fork() & mlock only)` | Workspace vault & single-threaded `fork()` tests execute in required CI on **Linux `x86_64` & `ARM64`** (observed `4 KiB` pages; nightly Rust `-Zsanitizer=address` runs on `x86_64` only) and **macOS `x86_64`**, plus `VirtualLock` tests on **Windows `x86_64`** and non-blocking scheduled/`workflow_dispatch` **macOS `ARM64`** (`mach_vm_allocate` / `VM_INHERIT_ZERO` & `mlock`, `#23`). | Dedicated Linux `MADV_DONTDUMP`/`MADV_WIPEONFORK`/rlimit assertions (`#25`) and `16 KiB`/`64 KiB`-page Linux ARM64 kernels. |
| **`VAULT-02`** | `Unverified (release blocker for VM snapshot-safety claims)` | Live Linux `x86_64` QEMU `-device vmgenid` snapshot-restore divergence & negative-control suite passes in CI (`#6`: `#14`, `#16`) with a guest `/dev/vmgenid` module; stock mainline Linux lack of `/dev/vmgenid` proven and documented. | `RB-03`, `#15` (post-`0.1` stock-Linux detection), `#29`. |
| **`SIDE-01`** | `Pending external review (Linux CI run + conditioner taint + asm audit needed)` | **All three S8 local prerequisites completed** in required Linux `x86_64` CI (`#7`: `#9`, `#10`): C ABI Timecop, `Sha3_512`/`EntropyAccumulator` conditioning Timecop (`S5-F5`), and `x86_64`/`aarch64`/`thumbv7em` `keccak_f1600` disassembly audit. | `RB-05` third-party full-binary & microarchitectural/hardware side-channel review. |
| **`RNG-01`** | `Supported (scoped)` | Executed across Linux `x86_64` & `ARM64`, macOS `x86_64`, and Windows `x86_64` CI (plus MSRV `1.87.0` unit tests). | Scoped to ideal uniform RBG input; Lemire loop count depends on public bounds. |
| **`ABI-01`** | `Qualified (macOS Unix consumers verified; caller buffer/handle preconditions apply)` | **Native Windows MSVC `cl.exe` C11/C++17/C++20 `staticlib` and `cdylib` (`clathrate.dll`) consumers** (debug/release, without ASan), Linux `x86_64` & `ARM64` `gcc`/`g++` and macOS Intel `clang`/`clang++` consumers (`staticlib` with ASan+UBSan and `cdylib` `fork()` + threads), in-module **WASI Preview 2 `wasm32-wasip2` `clathrate_*` entrypoints** (under Wasmtime `v52.0.1`, `#21`), and **Browser WASM `wasm32-unknown-unknown + wasm-js` `clathrate_*` exports** (both in-module and direct JS linear-memory calls + `clathrate_oqs_randombytes` `WebAssembly.RuntimeError: unreachable` trap checks in Headless Chromium `161.0.8219.4`, `#22`) now pass in required CI (`#4`/`#8`, `#18`/`#31`, `#21`/`#42`, `#22`), supplemented by non-blocking macOS ARM64 `clang`/`clang++` CI (`#23`). | Reproducible artifact checks (`#27`), caller buffer/concurrency preconditions. |

---

## 5. Open Backlog & Verification Commands

### 5.1 Open Issues Tracking Remaining Gates

- **Assurance & entropy policy**: `#19` (conservative `0`-credit policy for unqualified CPU jitter,
  `RB-01`), `#20` (explicit trust and quorum requirements for `strict_hybrid`, `RB-02`), `#29`
  (`0.1` experimental release readiness checklist).
- **Platform runtime qualification (`RB-04`)**: `#23` (awaiting off-peak hosted Apple Silicon run
  link on `macos-arm64.yml`), `#24` (x86_64 `RDSEED` verified across Linux/Windows/macOS AMD &
  Intel; awaiting dedicated `ARM64 FEAT_RNG` `PASS` capture on `hardware-rng.yml`), `#25` (Linux
  memory protection and `fork()` lifecycle assertions).
- **Supply chain, release engineering & performance**: `#27` (reproducible release builds and
  artifact verification), `#28` (automated performance regression tracking against S7).
- **Post-`0.1` VM snapshot recovery (`RB-03` / `VAULT-02`)**: `#15` (stock-Linux VM
  snapshot-restore detection beyond `/dev/vmgenid`).

### 5.2 Verify This Checkout Locally

```sh
python3 -BOO tools/s8_audit_verifier.py
python3 -BOO tools/s8_audit_verifier.py --self-test
python3 -BOO tools/dependency_policy_audit.py --self-test
python3 -BOO tools/keccak_asm_audit.py --self-test
python3 -BOO tools/qemu_vmgenid_runner.py --self-test
python3 -BOO tools/hw_rng_compat_runner.py --self-test
python3 -BOO tools/wasi_preview2_runner.py --self-test
python3 -BOO tools/browser_wasm_runner.py --self-test
bash tools/check_examples.sh
```
