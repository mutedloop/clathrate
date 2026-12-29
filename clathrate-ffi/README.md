# `clathrate-ffi`

Use this crate to call Clathrate from C or C++. Start with the
[standalone example](../README.md#c-and-c) and check every return status.
This experimental interface is not qualified for production cryptography.

## Artifacts & Header

Building `clathrate-ffi` produces `libclathrate.a` and `libclathrate.so` / `libclathrate.dylib` / `clathrate.dll` paired with [`include/clathrate.h`](./include/clathrate.h):

```bash
cargo build --locked -p clathrate-ffi --release
```

## CMake

A preview package contains the shared library, C header, license and
notices, and a relocatable CMake config. CMake 3.22 or newer is required.
After building with Cargo, run from the repository root:

```sh
cmake -S clathrate-ffi -B target/ffi-package -DCLATHRATE_ARTIFACT_DIR="$PWD/target/release"
cmake --install target/ffi-package --prefix "$PWD/target/ffi-install"
```

Set `CMAKE_PREFIX_PATH` to the installed or unpacked prefix and use:

```cmake
find_package(Clathrate CONFIG REQUIRED)
target_link_libraries(your_target PRIVATE Clathrate::clathrate)
```

See the [C and C++ chapter](https://mutedloop.github.io/clathrate/c-and-cpp.html)
for the complete build and test commands and the
[standalone CMake project](examples/cmake/CMakeLists.txt) for both consumers.
On Windows MSVC, make the package's `bin` directory available on `PATH`
or place `clathrate.dll` next to your application. The preview does not
package the static library.

### Linux x86-64 reproducibility check

Run `bash tools/reproducible_c_package.sh` on native Linux x86-64 GNU with
Rust 1.87.0, GNU build tools and CMake. The script uses committed `HEAD`,
not working-tree edits. It builds and compares two shared C package
payloads in separate directories, verifies the result, checks rejection
of a modified header, and runs the standalone CMake consumer. The
[workflow](../.github/workflows/reproducible-c-package.yml) uploads the
matching package, `SHA256SUMS`, and `BUILD-INFO.txt` without publishing.

To check the contents of the downloaded artifact on Linux, unpack it and
run `bash tools/reproducible_c_package.sh verify <artifact-directory>`.
This compares the payload against its checksum file; it does not
authenticate that file or the build metadata. A match applies to the
recorded toolchain and runner image, not other environments or the ZIP
container produced by GitHub Actions.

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
