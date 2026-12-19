# Sprint 5 implementation assurance: local re-audit

**2026-12-18, Apple M3 Pro, macOS 27.2.1, aarch64-apple-darwin.**
This matrix supersedes the initial S5 results. The changes affect tests, CI,
documentation and compilation of an unused browser-only helper, not the generator,
entropy policy, ABI declarations or dependencies. [S4 limitations](./ENTROPY_ASSESSMENT_S4_REPORT.md)
still apply. Test success is not a proof of memory safety or production readiness.

## 1. Qualification matrix

| Target / tool | Result | Evidence and limits |
| --- | --- | --- |
| Native workspace, rustc 1.100.1 | PASS | 57 debug (`PYTHONOPTIMIZE=2`) and 57 release: 28 core, 23 sys, 6 FFI. |
| Native feature selection | PASS | Standalone `--no-default-features`: 27 core, 23 sys, 5 FFI. Workspace `--all-features` checked, not run. |
| Native formatting, Clippy and rustdoc | PASS | Workspace, all Clippy targets, warnings denied for Clippy and docs. |
| Rust AddressSanitizer | PASS | 39 tests: 25 library and 14 sys integration. Standard library rebuilt; leak detection off. Not TSan, not every unsafe path. |
| C11, Apple Clang 21 | PASS | Static consumer, typed checks, strict hybrid handle and callback abort signal. |
| C++17 and C++20 | PASS | Static and dynamic consumers. ASan + nonrecovering UBSan required for **static C++ consumer code**; Rust library instrumentation is a separate run. Dynamic consumers check SIGABRT. |
| Miri, original S5 snapshot | PASS on selected paths | 15 archived passes, one additional separately observed pass. Not repeated on this revision; details below. |
| Miri OS paths | UNSUPPORTED | macOS `mlock` and `mach_continuous_time`, isolated subprocess I/O, WASI argument import. No conclusion about code beyond those stops. |
| ThreadSanitizer | NOT QUALIFIED | Initial standalone stable compiler probe failed to build; not a workspace TSan result. |
| Cortex-M `thumbv7em-none-eabihf` | PASS, compile only | Core all-feature strict Clippy; original no-default check. No instruction audit or hardware run. |
| `wasm32-wasip2` | PASS, compile only | Strict workspace Clippy. No WASI runtime qualification. |
| `wasm32-unknown-unknown` | PASS, compile only | FFI with `wasm-js`, strict Clippy. Original core all-feature check passed. Without JS support `getrandom` rejected the sys build. No browser run. |
| Linux x86_64, Windows MSVC | NOT RUN locally | [CI configuration](../.github/workflows/ci.yml) is not execution evidence. Windows excludes the Unix C/C++ consumer tests. Linux kernel page flags, VM restore and Valgrind remain unqualified locally. |

## 2. Lifecycle and concurrency

[Lifecycle tests](../clathrate-sys/tests/lifecycle_and_concurrency.rs) cover initializer
error propagation, debug redaction, exactly-once payload destruction on failed
replacement, inaccessible wiped state, successful recovery and explicit vault
zeroization. Strict allocation must report locked memory or `MemoryLockRefused`;
redaction still runs with best-effort allocation after refusal. The canary wipe
unit test simulates kernel zeroing. These tests do not observe memory after unmap.

Eager initialization fails under an impossible quorum for both variants. Lazy
256-bit generation and prediction-resistant generation check dirty-buffer clearing
on failure. Both variants reject 85-byte additional input. Four controlled sources
can satisfy a four-source quorum alone; disabling them leaves at most three built-ins.
The 256-bit test checks failed auto-reseed, failed PR, and recovery without relying
on a separate hardware availability probe. Other checks cover zero allowed calls,
64-byte equality and overflow, zero and one-second reseed intervals, and panic
behavior of the infallible adapter. The timer check uses elapsed time, not a
subsecond precision guarantee.

**S5-F1: fork scope.** The Rust integration test isolates sibling tests in a
subprocess and confirms one test actually ran. `--test-threads=1` is not proof
of a single OS thread: libtest can retain a coordinator. Treat this as empirical
behavior only. Four children inherited warmed 256/512 engines and the global pool;
fixed-input draws were distinct per engine across parent and children. A second
generation compared one child with its own child. Only the isolated Rust engines
expose the checked reseed counters. The standalone C++ consumer separately forks
once before creating workers and compares a 256-bit handle and global output.
No test establishes safety with locks held at fork. The child callback changes
an epoch, not inherited mutex ownership. Fork before starting workers; after a
multithreaded fork, exec before using the library. VM clones require a detectable
signal or explicit fresh seeding.

**S5-F3: pool semantics.** The original reseed branch was unreachable: at iteration
four, workers zero and one could not select case three. The corrected stress test
counts two successful explicit reseeds in addition to 256 distinct 32-byte draws
from 16 workers and typed draws. Scheduling and overlap are not guaranteed.
A [separate subprocess test](../clathrate-sys/src/engine.rs) poisons actual shards
in home order, checks the next usable shard is initialized, and checks fill and
reseed errors when all are poisoned. Discard output on failure: pool errors can
precede any buffer writes. `global_reseed` updates one shard at a time and can
partially succeed. It is not a barrier or a deadlock-freedom guarantee.

The 324-state model checks static free/busy/poisoned combinations and four home
indices, not production scheduling or fairness. Loom was evaluated, not run:
the actual synchronization uses standard mutexes, atomics, thread-local state
and OS calls. A separate Loom model would require new test dependencies and
an explicit mapping to those operations. ASan is not a substitute for race checks.

## 3. ABI, tools and CI

**S5-F2.** [C11](../clathrate-ffi/tests/c_abi_smoke.rs) and
[C++](../clathrate-ffi/tests/ffi_lifecycle_and_cpp_abi.rs) nested Cargo builds
now propagate the tested features, profile and target layout. C++ checks **16
macro values and 23 function declarations**, calls all 23 and links the explicit
shared library path. Header checks compare against expected declarations, not
automatically generated Rust signatures. The [header](../clathrate-ffi/include/clathrate.h)
is manually maintained; its maximum alpha macro corresponds to the core limit.
Consumers must serialize handle access and use valid disjoint buffers.

One intermediate live strict-hybrid construction returned `-5` (health/quorum
failure); its underlying source was not identified. The FFI matrix now checks
either successful strict-hybrid construction or that specific error with a null
handle. It independently exercises both strengths with ordinary handles. This
does not waive the C11 strict-hybrid success check. Buffer and scalar clearing
checks cover selected null, invalid bound and overlong input cases only.

**Miri.** The original `miri 0.1.0` run (nightly `781473635`, default isolation)
archived 10 core unit tests, two conformance tests, two sys tests and the FFI
boundary test. The archived section heading says 11 core tests; the runner
summary says 10. The separate deterministic modulated clock test passed outside
the archive. No second borrow model or complete unsafe-code coverage is claimed.
The Python oracle cannot spawn under isolation; the large APT sweep was excluded.

**S5-F4/F5.** Strict browser lint originally failed on an unused timer probe.
The probe is now compiled only for tests and targets other than browser WASM.
CI already discovers Unix C++ tests through workspace testing. The revised
workflow locks Cargo resolution, adds Linux release, standalone no-default,
all-feature and doc checks, extends Linux ASan to lifecycle tests and tightens
cross-target linting. It has not been run remotely. Linux [Timecop](../clathrate-ffi/tests/valgrind_timecop.c)
taints additional input during generation, not the conditioner or all secret
data. Miri and TSan remain outside CI.

## 4. Reproduction

Use the [roadmap baseline](./ASSURANCE_ROADMAP.md) for native debug/release,
formatting, lint and docs. Local cross checks used installed stable `rust-src`
with command-scoped unstable flags; CI uses installed targets instead.

```sh
set -e
for crate in clathrate-core clathrate-sys clathrate-ffi; do
  cargo test --locked -p "$crate" --no-default-features
done
cargo check --workspace --locked --all-features
ASAN_OPTIONS=detect_leaks=0 RUSTC_BOOTSTRAP=1 RUSTFLAGS=-Zsanitizer=address \
  cargo test --locked -Zbuild-std --target aarch64-apple-darwin --target-dir target/s5-reaudit-asan \
  --workspace --lib --test lifecycle_and_concurrency --test proof_suite \
  --test dyadic_float_verification --test entropy_source_model
RUSTC_BOOTSTRAP=1 cargo clippy --locked -Zbuild-std=core -p clathrate-core \
  --target thumbv7em-none-eabihf --all-features -- -D warnings
RUSTC_BOOTSTRAP=1 cargo clippy --locked -Zbuild-std=std,panic_abort --workspace \
  --target wasm32-wasip2 -- -D warnings
RUSTC_BOOTSTRAP=1 cargo clippy --locked -Zbuild-std=std,panic_abort -p clathrate-ffi \
  --target wasm32-unknown-unknown --features wasm-js -- -D warnings

# With the matching nightly, miri and rust-src active:
cargo miri test --locked -p clathrate-core --lib -- \
  --skip production_apt_recurrence_and_anchor_threshold --skip production_q38_against_decimal
cargo miri test --locked -p clathrate-core --test cryptographic_conformance -- \
  --exact official_nist_fips202_csrc_and_cavp_vectors xdrbg_multichunk_alpha_semantics_explicitly_characterized
cargo miri test --locked -p clathrate-sys --lib -- --exact \
  platform::tests::granularity_probe_rejects_stuck_timer_without_poisoning_os_platform \
  sources::tests::cpu_jitter_quarantines_synthetic_constant_step_clock \
  sources::tests::deterministic_clocks_against_production_granularity_and_health_monitor
cargo miri test --locked -p clathrate-ffi --lib -- --exact \
  tests::ffi_boundary_validation_and_error_zeroization_without_os_calls
```

Original evidence is in the local session `files/s5_audit_bundle/` under
`SHA256SUMS.txt`; the re-audit uses `reaudit_native.log`, `reaudit_asan.log`,
`reaudit_cross.log` and `REAUDIT_SHA256SUMS.txt`. These are local records,
not published CI attestations.
