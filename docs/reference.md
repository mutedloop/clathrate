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

| Target | Available evidence | What remains unverified |
| --- | --- | --- |
| macOS ARM64 | Local campaign on Apple M3 Pro; macOS CI (Clippy and workspace tests); `keccak_f1600` release disassembly audit; C `leancrypto` differential + `libFuzzer` harness | Other hardware, OS versions and silicon side-channel measurements |
| Linux x86_64 / Android | Ubuntu CI (debug, release, no-default-features, C/C++ ABI, AddressSanitizer, C ABI + `Sha3_512`/`EntropyAccumulator`/`Xdrbg*` Valgrind Timecop, `x86_64` & `aarch64` `keccak_f1600` disassembly audit, C `leancrypto` differential + `libFuzzer` campaigns, QEMU `-device vmgenid` `/dev/vmgenid` snapshot-restore harness) | Android runtime, hardware seed instructions, kernel page flags and stock-kernel VM restore without `/dev/vmgenid` |
| Windows x86_64 | Windows MSVC CI (Clippy, `66` workspace tests including `ProcessPrng`, `VirtualLock`, `QPC`, and MSVC `cl.exe` C11/C++17/C++20 `staticlib` & DLL ABI consumers) | Multi-host hardware qualification and Windows ASan |
| WASI Preview 2 | Ubuntu CI workspace Clippy cross-check | WASI runtime behavior |
| Browser WASM | Ubuntu CI Clippy cross-check with `wasm-js` | Browser integration and runtime behavior |
| Cortex-M4F | Ubuntu CI core Clippy cross-check and `thumbv7em-none-eabihf` `keccak_f1600` release disassembly audit | Actual device execution, source quality, hardware timing and lifecycle |

The [CI workflow](../.github/workflows/ci.yml) runs these automated checks on
Linux, macOS and Windows GitHub-hosted runners, alongside the isolated
out-of-workspace [C `leancrypto` differential and `libFuzzer` harness](../fuzz/README.md).
CI execution does not establish physical entropy, live VM snapshot recovery or
multi-architecture hardware qualification; see the
[implementation report](IMPLEMENTATION_ASSURANCE_S5_REPORT.md) and
[security limits](security.md).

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
