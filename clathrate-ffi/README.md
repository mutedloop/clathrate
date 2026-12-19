# `clathrate-ffi`

Use this crate to call Clathrate from C or C++. Start with the
[standalone example](../README.md#c-and-c) and check every return status.
This experimental interface is not qualified for production cryptography.

## Artifacts & Header

Building `clathrate-ffi` produces `libclathrate.a` and `libclathrate.so` / `libclathrate.dylib` / `clathrate.dll` paired with [`include/clathrate.h`](./include/clathrate.h):

```bash
cargo build --locked -p clathrate-ffi --release
```

## C API Overview (`clathrate.h`)

* **Global Sharded RBG Pool (checked `int32_t` return)**:
  * `clathrate_fill(uint8_t *buf, size_t len)`
  * `clathrate_fill_with_alpha(uint8_t *buf, size_t len, const uint8_t *alpha, size_t alpha_len)`
  * `clathrate_fill_pr(uint8_t *buf, size_t len, const uint8_t *alpha, size_t alpha_len)`
  * `clathrate_reseed(void)`
* **Isolated Handles (`256`-bit or `512`-bit `XDRBG`)**:
  * `clathrate_new`, `clathrate_generate`, `clathrate_generate_pr`, `clathrate_handle_reseed`, `clathrate_free`
* **Typed & Modulo-Bias-Free C RNG Helpers**:
  * Checked: `clathrate_u32`, `clathrate_u64`, `clathrate_uniform_u32`, `clathrate_uniform_u64`, `clathrate_f64_01` (plus `clathrate_handle_*` variants)
  * Direct-return (`arc4random_uniform` style, fail-closed via `abort()`): `clathrate_rng_u32()`, `clathrate_rng_u64()`, `clathrate_rng_uniform_u32(bound)`, `clathrate_rng_uniform_u64(bound)`, `clathrate_rng_f64_01()`
* **Fail-Closed `liboqs` Integration**:
  * `clathrate_oqs_randombytes(uint8_t *random_array, size_t bytes_to_read)` — drop-in callback for `OQS_randombytes_custom_algorithm`.

Check every status and discard output on error. Validation paths clear many outputs,
but global pool failures can occur before the buffer is touched. Direct-return RNG
helpers and the liboqs callback abort on unrecoverable failure. Serialize access
to each handle and keep input and output buffers disjoint. After a multithreaded
fork, exec before using Clathrate. Global reseeding is sequential, not atomic.

## Using liboqs

If your application already uses liboqs, include `oqs/oqs.h` and
`clathrate.h`, link both libraries, and register
`OQS_randombytes_custom_algorithm(clathrate_oqs_randombytes)` during startup
before starting workers. This changes the random callback for the process.
The callback cannot return an error: failure aborts the process. Use the
checked C API instead when your application needs to handle errors.

See [error handling](../docs/guides.md#handling-failure) and the
[C++ integration tests](tests/ffi_lifecycle_and_cpp_abi.rs).

## License

Licensed under the [Apache License, Version 2.0](../LICENSE).
