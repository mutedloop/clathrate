# Build and platform reference

[Documentation](README.md) / Reference

Use stable Rust 1.87 or later (verified in CI under `rustc 1.87.0` and current
stable). The [workspace manifest](../Cargo.toml) specifies edition 2024 and sets
`publish = false` across all three crates while experimental. Use a checkout and
local path dependencies as in the [quick start](../README.md#rust); no registry
publication is assumed.

## Build from the workspace root

```sh
cargo build --workspace --locked
cargo doc --locked --workspace --no-deps --open
cargo build --locked --release -p clathrate-ffi
```

The FFI package is `clathrate-ffi`, but the library name is `clathrate`.
Use [the header](../clathrate-ffi/include/clathrate.h) from the same revision
as the linked library. See [contributor checks](../CONTRIBUTING.md) for test prerequisites.

## Features

| Package | Defaults | Optional integration |
| --- | --- | --- |
| `clathrate-core` | No default features | `rand-core` for `rand_core` 0.10 traits |
| `clathrate-sys` | `rand-core` | `wasm-js` for browser randomness |
| `clathrate-ffi` | `rand-core` | `wasm-js` forwarded to the system crate |

Use `--no-default-features` on the selected package to check it without
default trait integration. This does not turn the system crate into `no_std`.

## Platform evidence

Native execution on a target OS and CPU is tracked separately from cross-compiled
static analysis (`cargo check`, Clippy, and `.o` disassembly). For full gate-by-gate
reconciliation after the frozen S8 baseline, see the
[post-S8 assurance status report](assurance/POST_S8_ASSURANCE_STATUS.md).

### Native runtime execution

| Target | Executed runtime evidence | What remains unverified |
| --- | --- | --- |
| Linux `x86_64` (`x86_64-unknown-linux-gnu`) | Required Ubuntu CI (locked workspace debug & release test suites, `--no-default-features`, Unix `gcc`/`g++` C11 and C++17/C++20 `staticlib` ASan+UBSan & `libclathrate.so` ABI consumers, nightly Rust `-Zsanitizer=address`, C ABI + `Sha3_512`/`EntropyAccumulator`/`Xdrbg*` Valgrind Timecop, `x86_64` `keccak_f1600` disassembly audit, C `leancrypto` differential + `libFuzzer` + ASan campaigns, MSRV `1.87.0`, and QEMU `-device vmgenid` `/dev/vmgenid` snapshot-restore harness) + opt-in `RDSEED` compatibility **`PASS`** on `AMD EPYC 7763` (`32/32` `8 B` debug/release, `ok_16`, `ok_8_trailing_preserved`, `MonitoredSource` `healthy` in [`hardware-rng.yml`](../.github/workflows/hardware-rng.yml) [run `51276532649`](https://github.com/mutedloop/clathrate/actions/runs/51276532649) & [run `51277187410`](https://github.com/mutedloop/clathrate/actions/runs/51277187410)) | Dedicated `mlock`/`MADV_DONTDUMP`/`MADV_WIPEONFORK` assertions (`#25`), physical TRNG lab entropy qualification (`ENT-03`), and stock-kernel VM restore without `/dev/vmgenid` (`#15`) |
| Linux `ARM64` (`aarch64-unknown-linux-gnu`) | Required GitHub-hosted Ubuntu ARM64 CI (`ubuntu-24.04-arm`, observed `4 KiB`-page heterogeneous Azure ARM64 pool with SKUs both without and with ARMv8.5 `FEAT_RNG` `rng`): asserts native `aarch64` host/target, runs workspace Clippy, locked workspace debug & release test suites (`SYS_getrandom`, `SecurePageBox`, single-threaded `fork()` divergence, `CpuHwRngSource` `RNDRRS` / fail-closed underflow zeroization, `gcc`/`g++` C11 and C++17/C++20 `staticlib` ASan+UBSan & `libclathrate.so` ABI consumers), `--no-default-features`, `check_examples.sh`, and deterministic C `leancrypto` differential tests; `aarch64` `keccak_f1600` release disassembly audited in CI; [`hardware-rng.yml`](../.github/workflows/hardware-rng.yml) verified **`UNSUPPORTED`** negative-path contracts on `ARM Neoverse N2 (0xd49)` ([run `51276532649`](https://github.com/mutedloop/clathrate/actions/runs/51276532649), [run `51277187410`](https://github.com/mutedloop/clathrate/actions/runs/51277187410)) | Dedicated `PASS` report on `FEAT_RNG` (`RNDRRS`) silicon in `hardware-rng.yml` (`#24`), Valgrind Timecop, nightly Rust `-Zsanitizer=address`, `libFuzzer`, and QEMU `vmgenid` (`x86_64` only); `16 KiB`/`64 KiB`-page Linux ARM64 kernels unverified; dedicated Linux page-flag assertions (`#25`) and stock-kernel VM restore (`#15`) |
| macOS `x86_64` (`x86_64-apple-darwin`) | Required GitHub-hosted Intel macOS CI (`macos-26-intel` in [`ci.yml`](../.github/workflows/ci.yml): workspace Clippy and locked workspace test suite including Darwin `getentropy`, `mach_vm_allocate` / `VM_INHERIT_ZERO` single-threaded `fork()` divergence, `mlock`, and Clang C11 and C++17/C++20 `staticlib` ASan+UBSan & `libclathrate.dylib` ABI consumers) + opt-in `RDSEED` compatibility **`PASS`** on `Intel Core i7-8700B` (`32/32` `8 B` debug/release in [run `51277187410`](https://github.com/mutedloop/clathrate/actions/runs/51277187410)) | Physical TRNG lab entropy qualification (`ENT-03`) and silicon side-channel measurements |
| macOS `ARM64` (`aarch64-apple-darwin`) | Non-blocking scheduled and manually dispatchable GitHub-hosted Apple Silicon workflow ([`macos-arm64.yml`](../.github/workflows/macos-arm64.yml) on `refs/heads/main`, asserting native `Darwin arm64` / `aarch64-apple-darwin` with `proc_translated=0`, workspace Clippy, debug & release workspace tests, `--no-default-features`, `check_examples.sh`, and deterministic C `leancrypto` differential tests; prior hosted `macos-15` execution on `main` in [run `50756186250`](https://github.com/mutedloop/clathrate/actions/runs/50756186250)), plus local native Apple M3 Pro (`Mac15,6`, `hw.optional.arm.FEAT_RNG=0` **`UNSUPPORTED`** negative-path verified) historical S1–S8 assurance campaign; intentionally kept outside required PR merge checks | Live `FEAT_RNG` (`RNDRRS`) silicon (`#24`), other Apple/ARM64 hosts, and silicon side-channel measurements |
| Windows `x86_64` (`x86_64-pc-windows-msvc`) | Required Windows MSVC CI (workspace Clippy and locked workspace test suite including `ProcessPrng`, `VirtualLock`, `QPC`, and `cl.exe` C11/C++17/C++20 `staticlib` & `clathrate.dll` ABI consumers) + opt-in `RDSEED` compatibility **`PASS`** on `Windows Server 2025` / `AMD64 Family 25` (`32/32` `8 B` debug/release in [run `51277187410`](https://github.com/mutedloop/clathrate/actions/runs/51277187410)) | Physical TRNG lab entropy qualification (`ENT-03`) and Windows ASan |

### Cross-compiled static and disassembly checks (no target runtime execution)

| Target | Cross-compiled check in Ubuntu CI | Missing runtime evidence |
| --- | --- | --- |
| Android (`target_os = "android"`) | Shares `cfg(any(target_os = "linux", target_os = "android"))` source paths in `clathrate-sys` (not cross-compiled in CI) | Android toolchain build and target runtime execution |
| WASI Preview 2 (`wasm32-wasip2`) | Workspace Clippy cross-check (`cargo clippy --locked --workspace --target wasm32-wasip2`) | Execution inside a WASI Preview 2 runtime (`#21`) |
| Browser WASM (`wasm32-unknown-unknown` + `wasm-js`) | `clathrate-core` `cargo check` and `clathrate-ffi --features wasm-js` Clippy cross-check | Headless browser runtime & WebCrypto failure-path execution (`#22`) |
| Cortex-M4F (`thumbv7em-none-eabihf`) | `clathrate-core` `#![no_std]` Clippy cross-check and `keccak_f1600` release disassembly audit | Actual MCU/emulator execution, entropy source integration, hardware timing, and lifecycle |

The [CI workflow](../.github/workflows/ci.yml) enforces all `11` build/test jobs across
Linux `x86_64`, Linux `ARM64` (`ubuntu-24.04-arm`), macOS `x86_64`
(`macos-26-intel`) and Windows `x86_64` GitHub-hosted runners, alongside the
required [dependency & license policy workflow](../.github/workflows/dependency-audit.yml)
(`12` required branch-protection checks total on `main`) and the isolated
out-of-workspace [C `leancrypto` differential and `libFuzzer` harness](../fuzz/README.md).
CI execution does not establish physical entropy, stock-kernel VM snapshot
recovery or multi-architecture hardware qualification; see the
[implementation report](IMPLEMENTATION_ASSURANCE_S5_REPORT.md),
[post-S8 assurance status report](assurance/POST_S8_ASSURANCE_STATUS.md), and
[security limits](security.md).

### Non-blocking macOS ARM64 CI workflow

`Test & Lint (macos-26-intel)` in [`ci.yml`](../.github/workflows/ci.yml) remains
the required macOS merge gate on `main` so GitHub-hosted Apple Silicon capacity
shortages do not block pull requests. Native Apple Silicon (`aarch64-apple-darwin`)
coverage runs separately on reviewed `main`-branch code via
[`macos-arm64.yml`](../.github/workflows/macos-arm64.yml) (scheduled daily at
`09:23 UTC` and manually dispatchable via `workflow_dispatch`).

1. **Find recent runs**:
   - In GitHub: **Actions → macOS ARM64 (Non-Blocking)**
     (`https://github.com/mutedloop/clathrate/actions/workflows/macos-arm64.yml`).
   - With GitHub CLI:
     ```sh
     gh run list --repo mutedloop/clathrate --workflow macos-arm64.yml --limit 10
     gh run view <run-id> --repo mutedloop/clathrate
     ```
2. **Distinguish runner allocation failures from Clippy or test failures**:
   Every run executes a lightweight `ubuntu-latest` companion job,
   `Classify Run Outcome (Runner Allocation vs Test Result)`, even when the
   Apple Silicon job never acquires a VM:
   - **`RUNNER_ALLOCATION_FAILURE` (hosted pool capacity shortage — no tests failed)**:
     `Test & Lint (..., Apple Silicon)` concludes `cancelled` with `runner_id=0`,
     `runner_name=""`, and `0` executed steps, while `Classify Run Outcome`
     succeeds (`conclusion: success`) and emits a `Runner Allocation Failure (No Tests Executed)`
     warning annotation and step summary.
   - **`TEST_OR_BUILD_FAILURE` (actual build, Clippy, or test defect)**:
     `Test & Lint (..., Apple Silicon)` acquires a runner (`runner_allocated=true`,
     OS and `aarch64-apple-darwin` recorded) and fails (`conclusion: failure`),
     and `Classify Run Outcome` also fails (`conclusion: failure`) while naming
     the failing stage (`os_probe`, `toolchain_probe`, `clippy`, `test_debug`, or
     `test_release`). Inspect failing logs with:
     ```sh
     gh run view <run-id> --repo mutedloop/clathrate --log-failed
     ```
3. **Rerun failed or unallocated runs on `main`**:
   ```sh
   # Rerun a queue-cancelled run (omit --failed when conclusion is cancelled):
   gh run rerun <run-id> --repo mutedloop/clathrate

   # Rerun only failed jobs after a transient failure:
   gh run rerun <run-id> --repo mutedloop/clathrate --failed

   # Or dispatch a fresh run on reviewed main (default macos-latest, or fallback macos-15):
   gh workflow run macos-arm64.yml --repo mutedloop/clathrate --ref main
   gh workflow run macos-arm64.yml --repo mutedloop/clathrate --ref main -f runner=macos-15
   ```

### Opt-in native `RDSEED` and `RNDRRS` hardware compatibility matrix

[`hardware_rng_compatibility.rs`](../clathrate-sys/tests/hardware_rng_compatibility.rs),
[`hw_rng_compat_runner.py`](../tools/hw_rng_compat_runner.py), and
[`hardware-rng.yml`](../.github/workflows/hardware-rng.yml) (`#24` / `ENT-03` /
`RB-04`) provide an opt-in functional hardware compatibility suite outside the
`12` required PR checks:

- **Scope boundary (not physical entropy qualification)**: Exercises CPU feature
  detection (`x86.rdseed` vs `aarch64.rand`), `CpuHwRngSource::is_available()`,
  bounded `8 B` single-word sweeps, `16 B` multi-word reads, `15 B` unaligned
  tail preservation (`[8..15]` untouched on `Ok(8)`), error-buffer zeroization,
  SP 800-90B `MonitoredSource` startup behavior, and default `ClathrateRbg256`
  quorum independence. Logs and uploaded JSON/Markdown artifacts record **only**
  sanitized OS/CPU/toolchain metadata and aggregate counters—never raw random
  bytes, seed words, or hex digests—and never infer or increase physical
  entropy credit (`CpuHwRngSource` remains fixed at `4,000` mbit/`u64`;
  `ENT-03` and `RB-04` remain open).
- **Result classifications**:
  - `PASS`: CPU feature advertised, all buffer/health/quorum contracts held, and
    at least one hardware seed read succeeded (`compatibility_evidence: true`).
  - `UNSUPPORTED`: CPU feature unadvertised on host silicon; documented
    fail-closed error and buffer-zeroization contracts verified
    (`compatibility_evidence: false`, negative-path evidence only).
  - `INCONCLUSIVE`: CPU feature advertised and all zeroization/quorum contracts
    held, but `0` reads succeeded within the bounded attempt budget due to
    transient hardware conditioner depletion (`compatibility_evidence: false`).
  - `SKIPPED`: Host architecture outside the requested instruction filter
    (`compatibility_evidence: false`).
  - `RUNNER_ALLOCATION_FAILURE`: GitHub Actions never allocated a hosted VM
    (`runner_id=0`, `0` steps executed; `compatibility_evidence: false`).
  - `FAIL`: Contract violation (unzeroized error buffer, modified unaligned
    tail, spurious availability without feature flag, or unexpected startup
    quarantine).
- **Run locally or dispatch on `main`**:
  ```sh
  # Offline verifier regressions + deterministic mock contract tests (no live HW sweeps):
  python3 -BOO tools/hw_rng_compat_runner.py --self-test
  cargo test --locked -p clathrate-sys --test hardware_rng_compatibility

  # Opt-in live host hardware probe via Cargo or generate sanitized JSON + Markdown under target/:
  CLATHRATE_HW_RNG_RUN_LIVE=1 CLATHRATE_HW_RNG_EMIT_STDOUT=1 \
    cargo test --locked -p clathrate-sys --test hardware_rng_compatibility -- --exact live_host_hw_rng_compatibility_probe --nocapture
  python3 -BOO tools/hw_rng_compat_runner.py \
    --run \
    --target-id local-host \
    --json-out target/hw-rng/local/report.json \
    --markdown-out target/hw-rng/local/summary.md

  # Require positive instruction execution (exits non-zero unless classification == PASS):
  python3 -BOO tools/hw_rng_compat_runner.py --run --require-pass

  # Dispatch on reviewed main (primary Linux x86_64 + Linux ARM64 matrix, or + Windows/macOS Intel):
  gh workflow run hardware-rng.yml --repo mutedloop/clathrate --ref main
  gh workflow run hardware-rng.yml --repo mutedloop/clathrate --ref main -f include_secondary_os=true
  ```
- **Recorded hardware compatibility baseline (`3f4c24f`, `rustc 1.100.1` / `LLVM 23.1.5`; `entropy_credit_inferred: false`)**:

  | Target | Host OS & CPU | Feature / Flag | `debug` & `release` Outcome | Evidence Link |
  | --- | --- | --- | --- | --- |
  | `linux-x86_64` (`RDSEED`) | `Ubuntu 26.04.1 LTS` (`Linux 7.0.0-1024-azure`), `AMD EPYC 7763` | `x86.rdseed=True` (`/proc/cpuinfo:flags=True`) | **`PASS`** (`32/0` `8 B`, `ok_16`, `ok_8_trailing_preserved`, `healthy`) | [run `51276532649`](https://github.com/mutedloop/clathrate/actions/runs/51276532649), [run `51277187410`](https://github.com/mutedloop/clathrate/actions/runs/51277187410) |
  | `windows-x86_64` (`RDSEED`) | `Windows Server 2025` (`10.0.26100`), `AMD64 Family 25 Model 17` | `x86.rdseed=True` | **`PASS`** (`32/0` `8 B`, `ok_16`, `ok_8_trailing_preserved`, `healthy`) | [run `51277187410`](https://github.com/mutedloop/clathrate/actions/runs/51277187410) |
  | `macos-x86_64` (`RDSEED`) | `macOS 26.7.3` (`Darwin 25.6.0`), `Intel Core i7-8700B` | `x86.rdseed=True` (`machdep.cpu.leaf7_features=True`) | **`PASS`** (`32/0` `8 B`, `ok_16`, `ok_8_trailing_preserved`, `healthy`) | [run `51277187410`](https://github.com/mutedloop/clathrate/actions/runs/51277187410) |
  | `linux-arm64` (`RNDRRS`) | `Ubuntu 24.04.5 LTS` (`Linux 7.0.0-1020-azure`), `ARM Neoverse N2 (0xd49)` | `aarch64.rand=False` (`/proc/cpuinfo:Features=False`) | **`UNSUPPORTED`** (`0/32` `underflow_zeroized`, `unavailable_unquarantined`) | [run `51276532649`](https://github.com/mutedloop/clathrate/actions/runs/51276532649), [run `51277187410`](https://github.com/mutedloop/clathrate/actions/runs/51277187410) |
  | `macos-arm64` (`RNDRRS`) | Local `macOS` (`Mac15,6`), `Apple M3 Pro` | `aarch64.rand=False` (`hw.optional.arm.FEAT_RNG=0`) | **`UNSUPPORTED`** (`0/32` `underflow_zeroized`, `unavailable_unquarantined`) | Local verification (`#24` remains open for live `ARM64 FEAT_RNG` `PASS`) |

## Side-channel checks and scope limits

Two automated checks cover `SIDE-01` in [CI](../.github/workflows/ci.yml):

1. **Valgrind Memcheck secret-taint ("Timecop") on Linux `x86_64`**:
   - [valgrind_timecop.c](../clathrate-ffi/tests/valgrind_timecop.c) poisons
     84-byte `alpha` inputs (`VALGRIND_MAKE_MEM_UNDEFINED`) across C ABI handle
     `reseed`, multi-chunk `generate`, `generate_pr`, `u64`/`f64_01`, global
     pool `fill_with_alpha`/`fill_pr`, and tainted `clathrate_free` zeroization.
   - [valgrind_timecop_conditioning.rs](../clathrate-ffi/tests/valgrind_timecop_conditioning.rs)
     poisons raw entropy frames entering `Sha3_512`, `EntropyAccumulator`
     (`64 B` single-block and `128 B` two-block counter-mode conditioning),
     `Xdrbg256`/`Xdrbg512` `instantiate` + `reseed` + `generate`, and vaulted
     `ClathrateRbg256`/`ClathrateRbg512` engines under
     `valgrind --tool=memcheck --track-origins=yes --error-exitcode=1`.
   - **Declassification boundary**: `PoisonedRawSeedSource` keeps raw frames
     tainted through conditioning. The harness marks terminal buffers, typed
     results and C return codes defined before checking or discarding them;
     these checks cannot establish that the return codes are independent
     of the input. Ordinary `cargo test` runs without Memcheck taint. In the
     end-to-end `MonitoredSource` path (`DeclassifiedHealthMonitoredSource`),
     raw samples remain defined during batch validation by `MonitoredSource`
     because NIST SP 800-90B `RCT` (`sample == last_sample`) and `APT`
     (`sample == anchor`) intentionally branch on consecutive raw-sample
     equality to report public health/quarantine faults, and validated batches
     are immediately re-poisoned before `EntropyAccumulator` absorption. Bounded
     integer sampling (`sample_uniform_*`) remains excluded from secret-output
     branch checks because Lemire's rejection loop count depends on rejected
     draws against public bounds.
2. **Cross-target `keccak_f1600` release disassembly inspection**:
   - [keccak_asm_audit.py](../tools/keccak_asm_audit.py) compiles
     `clathrate-core` (`--release`, `-C codegen-units=1`, `--emit=obj`) and
     inspects the `keccak_f1600` symbol with `llvm-objdump` across
     `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, and
     `thumbv7em-none-eabihf` for unexpected conditional branches, calls/tables,
     and secret-indexed memory operands or shift counts:

```sh
rustup component add llvm-tools-preview
rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu thumbv7em-none-eabihf
python3 -BOO tools/keccak_asm_audit.py --self-test
python3 -BOO tools/keccak_asm_audit.py

# Or on a host with `rust-src` installed instead of prebuilt target stdlibs:
python3 -BOO tools/keccak_asm_audit.py --allow-build-std
```

### Target and compiler scope limits

- **Toolchain and `LLVM` version specificity**: Emitted machine code is a
  property of the exact `rustc` / `LLVM` release, target triple, and
  optimization profile (`--release`). Under current stable `rustc` (`LLVM 23`),
  `x86_64` and `aarch64` fully unroll `Rho + Pi` (`1` backward `24`-round `RC`
  loop branch and `0` lane-indexed memory loads), whereas 32-bit Thumb-2
  (`thumbv7em-none-eabihf`) partially unrolls `Rho + Pi` (`2` public loop
  back-edges, `.rodata`-indexed `PI[t]`/`RHO[t]` constant loads, and `12`
  `it ne; movne` register half-swaps predicated on public `RHO[t] & 0x20`).
  Older toolchains (for example MSRV `rustc 1.87.0` / `LLVM 20`) may leave
  a `Rho + Pi` loop with bounds checks; re-run
  [keccak_asm_audit.py](../tools/keccak_asm_audit.py) whenever changing
  compilers, flags, or targets.
- **Not a hardware, microarchitectural, power, or EM proof**: Passing Valgrind
  Memcheck Timecop and static disassembly checks means neither reported a
  violation on the exercised paths or in the instructions modeled by the
  script. This is not proof of constant-time execution. It does not rule out
  data-dependent instruction latency on cores without constant-time barrel
  shifters, speculative execution / cache-bank leakage, compiler register spills
  across calls, differential power analysis (SPA/DPA), or electromagnetic (EM)
  side channels.

## Live QEMU `/dev/vmgenid` snapshot-restore check and kernel limits

In [CI](../.github/workflows/ci.yml), [qemu_vmgenid_runner.py](../tools/qemu_vmgenid_runner.py)
and [vmgenid_snapshot_probe.rs](../clathrate-sys/tests/vmgenid_snapshot_probe.rs)
exercise `OsPlatform::execution_context_token()` (`VAULT-02`) on Linux `x86_64`:

- Boots a Linux guest under `qemu-system-x86_64 -device vmgenid,guid=...` with a
  minimal `/dev/vmgenid` ACPI `miscdevice` kernel module exposing QEMU's 16-byte
  `VM_Gen_Counter` physical region via `read` and `MAP_SHARED` `mmap`.
- Snapshots a warmed guest process via QMP `migrate` and restores:
  1. Two **unchanged-GUID negative-control VMs** (verifying identical PID,
     unchanged `execution_context_token()`, `reseed_count == 1`, and
     byte-for-byte identical deterministic-`alpha` draws across
     `ClathrateRbg256`, `ClathrateRbg512`, and `global_fill_with_alpha`), and
  2. Two **sibling VMs with distinct `vmgenid` GUIDs** (verifying unchanged PID,
     `execution_context_token()` rotation before the first draw, automatic
     `VaultedDrbg` re-instantiation `reseed_count: 1 -> 2`, and divergent
     post-restore streams across `ClathrateRbg256`, `ClathrateRbg512`,
     `global_fill_with_alpha`, and `global_fill`).
- The host waits 200 ms before sending `RESUME`; the guest waits 50 ms before
  sampling the existing mapping. This checks the first sample after settling,
  not notification latency or syscall counts. The verifier checks exact output
  sizes and compares each sibling against both controls. The runner removes
  the temporary RAM snapshot on normal completion or exception.
- **Important stock-Linux boundary**: Mainline Linux `drivers/virt/vmgenid.c`
  (Linux 5.18+) consumes the ACPI `VM_Gen_Counter` buffer internally to reseed
  the kernel CSPRNG (`add_vmfork_randomness`), **without** registering a
  `/dev/vmgenid` character device (Amazon Linux instead exposes a 4-byte
  `/dev/sysgenid` counter). Consequently, `OsPlatform::execution_context_token()`
  in [`platform.rs`](../clathrate-sys/src/platform.rs) detects VM snapshot
  restores only on Linux guests that expose a 16-byte `mmap`pable `/dev/vmgenid`
  device; stock mainline Linux, macOS, Windows, and WASM guests still require
  explicit caller reseeding (`reseed_with_alpha` / `generate_pr`) on restore.
