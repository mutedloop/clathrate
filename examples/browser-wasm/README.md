# Browser WASM quickstart

Try Clathrate from a browser without an npm package or bundler. The sample
requests 32 bytes and displays only the byte count. Clathrate is experimental
and not recommended for production cryptography.

Install Rust 1.87 or newer, a matching `wasm-bindgen` CLI (`0.2.130`, also
used by the browser integration tests), and Python 3 for the local HTTP
server. Use the [upstream CLI release](https://github.com/wasm-bindgen/wasm-bindgen/releases/tag/0.2.130)
or install with `cargo install wasm-bindgen-cli --version 0.2.130 --locked`.

From the repository root:

```sh
rustup target add wasm32-unknown-unknown
cargo build --locked --release --manifest-path examples/browser-wasm/Cargo.toml \
  --target wasm32-unknown-unknown --target-dir target/browser-quickstart/build
mkdir -p target/browser-quickstart/www
cp examples/browser-wasm/index.html target/browser-quickstart/www/
wasm-bindgen --target web --out-dir target/browser-quickstart/www/pkg \
  target/browser-quickstart/build/wasm32-unknown-unknown/release/clathrate_browser_quickstart.wasm
python3 -m http.server 8000 --bind 127.0.0.1 --directory target/browser-quickstart/www
```

Open <http://127.0.0.1:8000> and click **Generate bytes**. The expected
message is `Generated 32 bytes.` Stop the server with Ctrl+C when finished.
Use loopback HTTP or HTTPS, not a `file:` URL or plain HTTP on a remote
host. WebCrypto is required; generation failures surface as JavaScript
errors, not empty or substitute output.

The [Rust wrapper](src/lib.rs) exports one function through `wasm-bindgen`.
See the [browser WASM reference](../../docs/reference.md#browser-wasm-runtime-integration-checks-webcrypto-failure-fixtures-and-coverage-limits)
for tested browser coverage and limits.
