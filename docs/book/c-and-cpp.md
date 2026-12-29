# C and C++

Clathrate is **experimental and not recommended for production cryptography**.
C and C++ use the same C ABI and public header; there is no separate C++ SDK.

## Build and install from source

Use a Clathrate checkout, Rust 1.87 or newer, CMake 3.22 or newer, and a
compiler that supports C11 and C++17. The shared-library package supports
Linux, macOS, and Windows MSVC. Run these commands from the checkout root
in Bash (Git Bash on Windows, with the MSVC toolchain installed):

```sh
cargo build --locked --release -p clathrate-ffi --target-dir target
cmake -S clathrate-ffi -B target/ffi-package \
  -DCLATHRATE_ARTIFACT_DIR="$PWD/target/release"
cmake --install target/ffi-package --prefix "$PWD/target/ffi-install"
cmake -S clathrate-ffi/examples/cmake -B target/ffi-consumer \
  -DCMAKE_PREFIX_PATH="$PWD/target/ffi-install"
cmake --build target/ffi-consumer --config Release
ctest --test-dir target/ffi-consumer -C Release --output-on-failure
```

Both tests should pass. This is a source build, not a download of a prebuilt
package. To link your own CMake target, set `CMAKE_PREFIX_PATH` to the
install prefix and add:

```cmake
find_package(Clathrate CONFIG REQUIRED)
target_link_libraries(your_target PRIVATE Clathrate::clathrate)
```

On Windows, when running outside CTest, put the install prefix's `bin`
directory on `PATH` or place `clathrate.dll` next to your executable.

## C11: fill a byte buffer

```c
{{#include ../../clathrate-ffi/examples/cmake/main.c}}
```

## C++17: fill a `std::array`

```cpp
{{#include ../../clathrate-ffi/examples/cmake/main.cpp}}
```

Both examples print the byte count, not the bytes. Check the status before
using output. On failure, discard the entire buffer, even if it looks
unchanged. See the [C interface reference] for isolated handles and the
[security limits] for platform assumptions.

[C interface reference]: https://github.com/mutedloop/clathrate/tree/main/clathrate-ffi
[security limits]: https://github.com/mutedloop/clathrate/blob/main/docs/security.md
