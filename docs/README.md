# Clathrate documentation

**Evaluating Clathrate?** Start with the [security limits](security.md).
For a first program, choose [Rust](../README.md#rust) or
[C and C++](../README.md#c-and-c). The Rust quickstart is available from
crates.io; the C and C++ quickstart uses a checkout.

## Build an application

| Task | Guide |
| --- | --- |
| Fill, sample and shuffle from Rust | [Rust cookbook](book/cookbook.md) |
| Choose between shared and isolated state | [Integration and configuration](guides.md) |
| React to a failed request | [Error handling](guides.md#handling-failure) |
| Use a process pool or restore a VM | [Fork and restore](security.md#fork-and-restore) |
| Link from C or C++ | [C and C++ examples](https://mutedloop.github.io/clathrate/c-and-cpp.html) |
| Connect liboqs | [C ABI and liboqs](../clathrate-ffi/README.md) |
| Try the browser WebAssembly API | [Browser WASM quickstart](book/browser-wasm.md) |
| Work without an OS | [Embedded integration](../clathrate-core/README.md) |
| Check a target or Cargo feature | [Build reference](reference.md) |

To preview the developer guide as a site, run `mdbook build` from the
repository root with mdBook 0.5.4 and open `target/book/index.html`.

## Understand the design

- [Follow a request through the system](architecture.md) or [look up a term](architecture.md#glossary).
- [Interpret benchmark results](performance.md) before comparing platforms.
- [Read the mathematical notes](PROOFS_AND_MATH.md) alongside the
  [verification scope](MATH_VERIFICATION_S3_REPORT.md). Tests and model
  assumptions are not unconditional security guarantees.

## Review or contribute

The [assurance index](assurance/README.md) separates the historical test
campaign from current usage guidance. It includes the claims register,
standards mapping, open release blockers and reproduction instructions.

For changes, see [Contributing](../CONTRIBUTING.md), the
[dependency and license policy](dependency-policy.md), and the
[changelog](../CHANGELOG.md). Report suspected vulnerabilities
[privately](../SECURITY.md).
