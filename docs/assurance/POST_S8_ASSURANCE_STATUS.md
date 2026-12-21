# Post-S8 assurance status report (`RB-01`–`RB-05`)

[Documentation](../README.md) / [Assurance](README.md) / Post-S8 status

- **Report date**: `2026-12-21`
- **Baseline `main` revision**: `30971e1` + `#18` (through merged PRs `#3`, `#8`–`#16`, and `#30`, closing `#4`, `#5`, `#6`, `#7`, and `#17`, plus `#18` native Linux ARM64 CI)
- **Historical S8 composite snapshot**: `747352ee3390bc15a7aa1d4f4643a46cdf0e36cba2351548932f7028c36c659b` ([`S8.sha256`](S8.sha256))
- **Pinned root `Cargo.lock` SHA-256**: `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238` (unchanged since S1)
- **Overall status**: **Experimental — not production-certified.** Post-S8 engineering closed concrete CI, ABI, differential-fuzzing, disassembly, Timecop, and QEMU hypervisor harness gaps, while preserving the frozen S8 production implementation and keeping external review and entropy-policy gates open.

---

## 1. Purpose and Immutability Invariants

The Sprint 1–Sprint 8 reports ([`ASSURANCE_ROADMAP.md`](../ASSURANCE_ROADMAP.md),
[`SECURITY_CLAIMS_REGISTER.md`](../SECURITY_CLAIMS_REGISTER.md),
[`CONFORMANCE_S2_REPORT.md`](../CONFORMANCE_S2_REPORT.md)–[`PERFORMANCE_BASELINE_S7_REPORT.md`](../PERFORMANCE_BASELINE_S7_REPORT.md),
and [`AUDIT_PACKAGE_S8.md`](../AUDIT_PACKAGE_S8.md)) are **frozen historical records** of the
initial `v0.1.0` local assurance campaign on Apple Silicon (`Mac15,6`, `aarch64-apple-darwin`).
They are SHA-256-pinned in [`S8.sha256`](S8.sha256) and enforced by
[`s8_audit_verifier.py`](../../tools/s8_audit_verifier.py) (`43` positive/negative regressions)
so historical findings are never retroactively edited.

This document reconciles what has been verified on `main` **after** S8 (`#4`, `#5`, `#6`, `#7`,
and their hardening follow-ups) against the five S8 release gates (`RB-01`–`RB-05`), what remains
unverified, and which open issues track the remaining work:

1. **Frozen production logic**: Production Rust and C ABI implementation logic in
   [`clathrate-core/src/`](../../clathrate-core/src), [`clathrate-sys/src/`](../../clathrate-sys/src),
   [`clathrate-ffi/src/lib.rs`](../../clathrate-ffi/src/lib.rs), and
   [`clathrate.h`](../../clathrate-ffi/include/clathrate.h), together with root
   [`Cargo.toml`](../../Cargo.toml) dependencies and [`Cargo.lock`](../../Cargo.lock), remain
   behaviorally identical to S8 (only SPDX headers and reviewed documentation/test pins registered
   in `DOCUMENTED_SOURCE_PINS` inside [`s8_audit_verifier.py`](../../tools/s8_audit_verifier.py)
   changed).
2. **No silent claim promotion**: Formal claim dispositions in
   [`SECURITY_CLAIMS_REGISTER.md`](../SECURITY_CLAIMS_REGISTER.md) remain at their S8 values until
   every requirement of the governing release gate is satisfied.

---

## 2. Summary of Post-S8 Merged Changes (`#3`–`#18`)

| Issue / Scope | Merged PR(s) & `main` Merge Commits | Harnesses & Tooling Added or Hardened | Primary Gate(s) & Claim(s) Addressed |
| --- | --- | --- | --- |
| **S9 maintenance & MSRV** | PR `#3` (`6dff0e4`) | SHA-pinned GitHub Actions, dedicated `Rust 1.87.0` MSRV job, `publish = false` enforcement, Dependabot `.github/` compatibility | Repository integrity & [`s8_audit_verifier.py`](../../tools/s8_audit_verifier.py) |
| **`#4` — Native Windows MSVC C/C++ ABI** | PR `#8` (`6a8dcd7`) | Extended [`c_abi_smoke.rs`](../../clathrate-ffi/tests/c_abi_smoke.rs) and [`ffi_lifecycle_and_cpp_abi.rs`](../../clathrate-ffi/tests/ffi_lifecycle_and_cpp_abi.rs) to compile and execute native MSVC `cl.exe` C11, C++17, and C++20 consumers against both `clathrate.lib` (`staticlib`) and `clathrate.dll.lib` + `clathrate.dll` (`cdylib`), including abort-path exit status checks | `RB-04` (`ABI-01`, `ENT-02`, `VAULT-01`) |
| **`#7` — Conditioning Timecop & `keccak_f1600` disassembly audit** | PR `#9` (`db73e42`), PR `#10` (`33c8b52`) | Extended [`valgrind_timecop.c`](../../clathrate-ffi/tests/valgrind_timecop.c); added [`valgrind_timecop_conditioning.rs`](../../clathrate-ffi/tests/valgrind_timecop_conditioning.rs) tainting `Sha3_512`, `EntropyAccumulator` (`64 B` and `128 B` counter-mode), `Xdrbg*`, and vaulted `ClathrateRbg*` (`S5-F5`); added [`keccak_asm_audit.py`](../../tools/keccak_asm_audit.py) (`16` `-BOO` self-tests) auditing `x86_64`, `aarch64`, and `thumbv7em-none-eabihf` release object code; enforced presence of all `DOCUMENTED_SOURCE_PINS` files | `RB-05` (`SIDE-01`) |
| **`#5` — Isolated C `leancrypto` differential & `libFuzzer` suite** | PR `#11` (`fbe7f0d`), PR `#12` (`b8b46ce`), PR `#13` (`39e296c`) | Added isolated out-of-workspace [`fuzz/`](../../fuzz/README.md) crate pinning all `91` transitive C/header/template files of `smuellerdd/leancrypto` (`ae226383c455`) by SHA-256 inside `OUT_DIR`, compiling with C + Rust ASan and `libFuzzer` across `sponges_chunked`, `xdrbg_single_chunk`, and `xdrbg_multichunk_alpha`, plus deterministic conformance/errno/zero-length tests ([`differential_conformance.rs`](../../fuzz/tests/differential_conformance.rs)) | `RB-05` (`PRIM-02`, `DRBG-01`, `DRBG-03`) |
| **`#6` — Live Linux QEMU `-device vmgenid` snapshot-restore harness** | PR `#14` (`9d33412`), PR `#16` (`8a4240b`) | Added [`qemu_vmgenid_runner.py`](../../tools/qemu_vmgenid_runner.py) (`17` `-BOO` self-tests, transient guest RAM cleanup, strict hex/counter/control validation) and [`vmgenid_snapshot_probe.rs`](../../clathrate-sys/tests/vmgenid_snapshot_probe.rs); switched required macOS CI leg to `macos-26-intel` to eliminate hosted ARM64 runner queue timeouts; enforced all `10` CI checks in `main` branch protection | `RB-03` (`VAULT-02`), `RB-04` |
| **`#17` — Post-S8 status report & platform matrix** | PR `#30` (`30971e1`) | Added [`POST_S8_ASSURANCE_STATUS.md`](POST_S8_ASSURANCE_STATUS.md) and split native vs cross-compiled target evidence in [`reference.md`](../reference.md) | `RB-01`–`RB-05` documentation clarity |
| **`#18` — Native Linux ARM64 CI** | `#18` ([`ci.yml`](../../.github/workflows/ci.yml)) | Added required `Test & Lint (ubuntu-24.04-arm)` check (`Linux 7.0.0-1020-azure aarch64`, `4 KiB` pages, `FEAT_RNG` absent on guest vCPU) running native `aarch64-unknown-linux-gnu` Clippy, `71` debug/release workspace tests (`SYS_getrandom`, `SecurePageBox`, `fork()`, `gcc`/`g++` C11/C++17/C++20 `staticlib` ASan+UBSan & `libclathrate.so` ABI), `--no-default-features`, `check_examples.sh`, and C `leancrypto` differential tests (`11` required checks on `main`) | `RB-04` (`ENT-02`, `VAULT-01`, `ABI-01`) |

---

## 3. Release Gate Reconciliation (`RB-01`–`RB-05`)

| Gate ID | S8 Baseline Status | Current Post-S8 Status (`8a4240b`) | Post-S8 Evidence Added | Remaining Limitations & Next Steps |
| --- | --- | --- | --- | --- |
| **`RB-01` (`ENT-01`)** | **Open release blocker** (`CpuJitterSource` `500 mbit/u64` physical min-entropy unverified) | **Open release blocker** (unchanged) | None — [`sources.rs`](../../clathrate-sys/src/sources.rs) remains frozen at S8. | `CpuJitterSource` has no stochastic physical noise model, dropped below `0.500 b` under macOS Background QoS (`H_r = 0.470`), exhibits `rotl(1) ^ delta` bit cancellation (`S4-F2`), and has `0` SP 800-90B captures on Linux/Windows/`x86_64`. **Next step**: `#19` (define a conservative `0`-credit policy for unqualified CPU jitter). |
| **`RB-02` (`COND-02`)** | **Open release blocker — unconditional claim withdrawn** (`strict_hybrid` compromised-OS resistance) | **Open release blocker — unconditional claim remains withdrawn** | [`valgrind_timecop_conditioning.rs`](../../clathrate-ffi/tests/valgrind_timecop_conditioning.rs) (`#7`) verified constant-time Memcheck taint propagation through `EntropyAccumulator`, but did not alter credit accounting. | `EntropyAccumulator` pools `NonPhysical` and `Physical` millibits into a single sum (`S4-F5`/`V2`); `OsEntropySource` supplies `480,000 mbit` in Round `0` and pulls only `1` jitter batch (`4.0` nominal bits). **Next step**: `#20` (define explicit trust and separated quorum requirements for `strict_hybrid`). |
| **`RB-03` (`VAULT-02`)** | **Open release blocker** (`0` live hypervisor tests; Linux `/dev/vmgenid` only) | **Partially mitigated (mechanism proven on QEMU + `/dev/vmgenid` bridge; stock-kernel & cross-OS gate remains open)** | `#6` (`#14`, `#16`): live Linux `x86_64` QEMU `-device vmgenid` QMP `migrate` / `-incoming defer` campaign verifies `2` unchanged-GUID negative controls (`reseed_count == 1`, identical deterministic draws) and `2` distinct-GUID siblings (`PID` unchanged, pre-draw `execution_context_token()` rotation after settling, `reseed_count: 1 -> 2`, pairwise divergent `ClathrateRbg256`, `ClathrateRbg512`, `global_fill_with_alpha`, and `global_fill` outputs). | **QEMU bridge vs stock Linux**: Mainline Linux `drivers/virt/vmgenid.c` (5.18+) consumes `VM_Gen_Counter` internally (`add_vmfork_randomness`) **without** exposing `/dev/vmgenid` (Amazon Linux exposes 4-byte `/dev/sysgenid`); our QEMU test loads a minimal guest `miscdevice` module (`clathrate_vmgenid_dev.ko`) to expose `/dev/vmgenid`. Stock Linux, macOS, Windows, WASM, and bare-metal still require explicit caller reseeding on restore. **Next steps**: `#15` (post-`0.1` stock-Linux restore detection design) and `#29`. |
| **`RB-04` (Multi-OS & Silicon Execution)** | **Open qualification gate** (macOS ARM64 local execution only; CI unrun) | **Substantially narrowed (Linux `x86_64`, Linux `ARM64`, Windows `x86_64` MSVC, and macOS `x86_64` native required CI active; WASM/MCU/HW-RNG runtime gaps remain)** | Required 11-job GitHub Actions CI on `main` runs native `Linux x86_64` (`71` debug/release tests, `--no-default-features`, ASan, Valgrind, QEMU, `leancrypto` fuzz, MSRV `1.87.0`), native `Linux ARM64` (`ubuntu-24.04-arm`, `4 KiB` pages, `71` debug/release tests + C11/C++17/C++20 ABI + `leancrypto` differential via `#18`), native `Windows x86_64` MSVC (`66` tests + C11/C++17/C++20 `staticlib`/`DLL` ABI via `#4`/`#8`), and native `macOS x86_64` (`macos-26-intel`, `71` tests). | Non-blocking `macOS ARM64` hosted CI (`#23`), `WASI Preview 2` runtime (`#21`), `Browser WASM` runtime (`#22`), live `RDSEED`/`RNDRRS` silicon compatibility (`#24`), dedicated Linux `mlock`/`MADV_DONTDUMP`/`MADV_WIPEONFORK` assertions (`#25`), Android runtime, and Cortex-M4F hardware execution remain open. |
| **`RB-05` (External Crypto & Side-Channel Audit)** | **Open external audit gate** (`leancrypto` not linked; `Sha3_512` untainted in Timecop; machine code unaudited; no third-party review) | **Local differential & binary-hygiene prerequisites completed; independent external review remains open** | `#5` (`#11`–`#13`): isolated C `leancrypto` (`ae226383c455`) differential + `libFuzzer` + ASan suite (`sponges_chunked`, `xdrbg_single_chunk`, `xdrbg_multichunk_alpha`). `#7` (`#9`–`#10`): Valgrind Memcheck Timecop extended to `Sha3_512` & `EntropyAccumulator` (`S5-F5` closed) + `keccak_f1600` disassembly audit on `x86_64`, `aarch64`, and `thumbv7em-none-eabihf`. | Independent third-party cryptanalysis of `XDRBG`, non-FIPS `Xdrbg512`/`SHAKE512`, 2-block counter-mode `SHA3-512` conditioning, and the multi-chunk `\|alpha\| > 0` single-absorption convention remains unperformed. Static `keccak_f1600` inspection and Linux `x86_64` Memcheck do not prove full-binary stack/register spill erasure or silicon power/EM/microarchitectural constant-time behavior. |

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

| Claim ID | Frozen S8 Register Disposition | Post-S8 Technical Delta on `main` (`8a4240b`) | Open Issues / Remaining Gate |
| --- | --- | --- | --- |
| **`PRIM-01`** | `Supported (scoped)` | Added C `leancrypto` chunked streaming & `libFuzzer` + ASan parity on `Sha3_512` & `Shake256` (`#5`); executed natively on Linux `x86_64`, macOS `x86_64`, and Windows `x86_64` CI. | Scoped to byte-oriented API; not CAVP/FIPS 140-3 validated. |
| **`PRIM-02`** | `Qualified (non-FIPS; pending external C differential)` | **Local C differential gap closed** via direct `lc_shake512` streaming/one-shot `libFuzzer` + deterministic differential suite (`#5`). Remains non-FIPS. | `RB-05` external review (`#29`). |
| **`DRBG-01`** | `Qualified (multi-chunk alpha > 0 convention pending external review)` | Verified single-chunk parity, `0`-byte ratchet difference, and decomposed multi-chunk `alpha` equivalence against C `leancrypto` (`#5`). | `RB-05` external cryptanalysis of multi-chunk `alpha` convention. |
| **`DRBG-02`** | `Qualified (scoped to Category 5 / 128-bit Grover reseed bound; pending external review)` | Unchanged mathematical scope; lifecycle & counter checks now run across Linux, macOS Intel, and Windows CI. | `RB-05` external cryptographic review; depends on seed entropy (`ENT-01`–`ENT-03`). |
| **`DRBG-03`** | `Pending external review (non-FIPS experimental track)` | **Local C `leancrypto` `XDRBG-512` differential gap closed** (`#5`); non-FIPS `SHAKE512` and 2-block `SHA3-512` seed expansion still await independent cryptanalysis. | `RB-05` external cryptanalysis (`#29`). |
| **`DRBG-04`** | `Supported (scoped; S3-F1 & register/stack spill caveats)` | `0`-byte `generate` state ratchet explicitly cross-checked against C `leancrypto` (`#5`); register/stack spill caveat unchanged. | `RB-05` binary stack/spill review. |
| **`DRBG-05`** | `Qualified (requires fresh uncompromised entropy on reseed / generate_pr)` | Prediction-resistant and VM-restore re-instantiation paths exercised on Linux/macOS/Windows CI and QEMU `/dev/vmgenid` (`#6`). | Depends on uncompromised entropy (`RB-01`, `RB-02`, `#19`, `#20`). |
| **`COND-01`** | `Qualified (pending external cryptographic composition review)` | `EntropyAccumulator` (`64 B` & `128 B` counter-mode) verified free of Memcheck secret-dependent branches/loads under Valgrind Timecop (`#7`). | `RB-05` external review of 2-block `SHA3-512` counter-mode KDF. |
| **`COND-02`** | `Withdrawn (release blocker for compromised-OS hybrid claims)` | Unchanged — unconditional compromised-OS hybrid claim remains **withdrawn**. | `RB-02`, `#19`, `#20`. |
| **`HLTH-01`** | `Qualified (S3-F2..S3-F4, S3 V1, S4-F3 limits)` | Executed natively across Linux `x86_64`, macOS `x86_64`, and Windows `x86_64` CI; Timecop declassification boundary documented (`#7`). | Documented SP 800-90B monitor caveats stand. |
| **`ENT-01`** | `Unverified (release blocker for physical-entropy & ESV claims)` | Unchanged — `CpuJitterSource` `500 mbit/u64` physical credit remains **unverified**. | `RB-01`, `#19`. |
| **`ENT-02`** | `Qualified (platform CSPRNG trust assumption; macOS runtime only)` | Native OS CSPRNG paths now execute in CI on **Linux `x86_64` & `ARM64`** (`SYS_getrandom`), **Windows `x86_64`** (`ProcessPrng`), and **macOS `x86_64`** (`getentropy`), alongside local **macOS `ARM64`**. | WASI (`#21`), Browser WASM (`#22`), macOS ARM64 CI (`#23`). |
| **`ENT-03`** | `Pending external review (hardware lab required)` | Unavailable-`CpuHwRngSource` fail-closed behavior runs in CI if host lacks feature, but dedicated `RDSEED`/`RNDRRS` silicon matrix is not yet wired. | `RB-04`, `#24`. |
| **`VAULT-01`** | `Qualified (macOS single-threaded fork() & mlock only)` | Workspace vault & single-threaded `fork()` tests now execute in CI on **Linux `x86_64` & `ARM64`** (including `x86_64` nightly ASan) and **macOS `x86_64`**, plus `VirtualLock` tests on **Windows `x86_64`**. | Dedicated Linux `MADV_DONTDUMP`/`MADV_WIPEONFORK`/rlimit assertions (`#25`). |
| **`VAULT-02`** | `Unverified (release blocker for VM snapshot-safety claims)` | Live Linux `x86_64` QEMU `-device vmgenid` snapshot-restore divergence & negative-control suite passes in CI (`#6`: `#14`, `#16`) with a guest `/dev/vmgenid` module; stock mainline Linux lack of `/dev/vmgenid` proven and documented. | `RB-03`, `#15` (post-`0.1` stock-Linux detection), `#29`. |
| **`SIDE-01`** | `Pending external review (Linux CI run + conditioner taint + asm audit needed)` | **All three S8 local prerequisites completed** in required Linux CI (`#7`: `#9`, `#10`): C ABI Timecop, `Sha3_512`/`EntropyAccumulator` conditioning Timecop (`S5-F5`), and `x86_64`/`aarch64`/`thumbv7em` `keccak_f1600` disassembly audit. | `RB-05` third-party full-binary & microarchitectural/hardware side-channel review. |
| **`RNG-01`** | `Supported (scoped)` | Executed across Linux `x86_64` & `ARM64`, macOS `x86_64`, and Windows `x86_64` CI (plus MSRV `1.87.0` unit tests). | Scoped to ideal uniform RBG input; Lemire loop count depends on public bounds. |
| **`ABI-01`** | `Qualified (macOS Unix consumers verified; caller buffer/handle preconditions apply)` | **Native Windows MSVC `cl.exe` C11/C++17/C++20 `staticlib` and `cdylib` (`clathrate.dll`) consumers** plus Linux `x86_64` & `ARM64` `gcc`/`g++` and macOS Intel `clang`/`clang++` consumers now pass in CI (`#4`/`#8`, `#18`). | Reproducible artifact checks (`#27`), caller buffer/concurrency preconditions. |

---

## 5. Open Backlog & Verification Commands

### 5.1 Open Issues Tracking Remaining Gates

- **Assurance & entropy policy**: `#19` (conservative `0`-credit policy for unqualified CPU jitter,
  `RB-01`), `#20` (explicit trust and quorum requirements for `strict_hybrid`, `RB-02`), `#29`
  (`0.1` experimental release readiness checklist).
- **Platform runtime qualification (`RB-04`)**: `#21` (WASI Preview 2 runtime tests), `#22`
  (browser WASM `wasm-js` runtime tests), `#23` (non-blocking macOS ARM64 CI alongside required
  `macos-26-intel` CI), `#24` (native `RDSEED` and `RNDRRS` compatibility tests), `#25` (Linux
  memory protection and `fork()` lifecycle assertions).
- **Supply chain, release engineering & performance**: `#26` (automated dependency advisory and
  license policy checks), `#27` (reproducible release builds and artifact verification), `#28`
  (automated performance regression tracking against S7).
- **Post-`0.1` VM snapshot recovery (`RB-03` / `VAULT-02`)**: `#15` (stock-Linux VM
  snapshot-restore detection beyond `/dev/vmgenid`).

### 5.2 Verify This Checkout Locally

```sh
python3 -BOO tools/s8_audit_verifier.py
python3 -BOO tools/s8_audit_verifier.py --self-test
python3 -BOO tools/keccak_asm_audit.py --self-test
python3 -BOO tools/qemu_vmgenid_runner.py --self-test
bash tools/check_examples.sh
```
