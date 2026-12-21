# Security assumptions and limits

[Documentation](README.md) / Security

**Status: experimental.** Do not treat this library as a production-qualified
randomness provider. For a supported production deployment, use an established
provider approved for your environment.

## What must be trusted

The system-backed path assumes the OS supplies trustworthy randomness.
The application must also protect its process, respect the API's memory
and threading rules and handle failures. The standalone core instead relies
on the caller for fresh, sufficiently unpredictable seeds and reseeding.

CPU timing noise has not been shown to provide its assigned entropy credit.
Even with `strict_hybrid`, a contributor can satisfy the source-count rule
without supplying enough independent entropy to compensate for an untrusted
OS. Health checks are not evidence of independence.

## Fork and restore

- Fork before starting workers where possible. After a multithreaded fork,
  **exec before calling Clathrate in the child**. Inherited locks can remain held.
- A VM snapshot can duplicate generator state. While Linux
  `OsPlatform::execution_context_token()` polls `/dev/vmgenid` via `mmap` when
  present (verified under QEMU `-device vmgenid` with a guest `/dev/vmgenid`
  bridge in [reference.md](reference.md#live-qemu-devvmgenid-snapshot-restore-check-and-kernel-limits)),
  **stock mainline Linux kernels (`drivers/virt/vmgenid.c`) do not expose a
  `/dev/vmgenid` character device**, and macOS, Windows, WASM, and bare-metal
  targets have no VM generation signal. Do not assume automatic recovery. Stop
  generation on restore until the application can obtain fresh trusted input
  and reinitialize or reseed every affected engine.
- Page locking and dump exclusion depend on the target and OS policy. They
  do not protect against a compromised host or guarantee erasure of all copies.

## What local testing does not establish

XDRBG-256 uses SHAKE256. XDRBG-512 uses a nonstandard SHAKE512 variant.
Use of FIPS 202 primitives does not make either generator SP 800-90A approved
or the module FIPS 140-3 validated. Statistical tests do not prove security.
Automated Valgrind Timecop and `keccak_f1600` disassembly checks apply only to
the inspected `rustc` / `LLVM` version and targets and do not establish
hardware microarchitectural, power, or electromagnetic side-channel resistance;
see [side-channel checks and scope limits](reference.md#side-channel-checks-and-scope-limits).
Independent cryptographic and compiled-code review are outstanding.

See [open release gates](AUDIT_PACKAGE_S8.md#1-executive-release-blockers--disposition-summary),
the [post-S8 assurance status report](assurance/POST_S8_ASSURANCE_STATUS.md),
and [platform coverage](reference.md). [Report a vulnerability privately](../SECURITY.md).
