# SPDX-FileCopyrightText: 2026 mutedloop
# SPDX-License-Identifier: Apache-2.0

"""Build and execute locked `wasm32-unknown-unknown` + `wasm-js` integration tests in Headless Chromium (`#22` / `RB-04`).

Capabilities:
  1. Live Headless Browser Runtime Suite (`python3 -BOO tools/browser_wasm_runner.py --run`):
     - Bootstraps and SHA-256-verifies official `wasm-bindgen/wasm-bindgen` `0.2.130` CLI archives
       and the zero-dependency `playwright-core` `1.66.1` tarball under `target/`, canonicalizing
       all executable paths and re-hashing `wasm-bindgen`, `node`, `playwright-core` entrypoints,
       and Chromium immediately before every subprocess invocation.
     - Snapshots `Cargo.lock` before and after `--locked` builds to guarantee lockfile immutability,
       and enforces zero guest/browser text echoing in failure diagnostics so neither hex nor
       numeric byte arrays can leak into CI logs.
     - Compiles `clathrate-ffi --test browser_wasm_runtime --target wasm32-unknown-unknown` across
       all four `(debug | release) x (default rand-core | --no-default-features)` `--features wasm-js`
       configurations PLUS the standalone production `cdylib` (`clathrate.wasm`), binds each via
       `wasm-bindgen 0.2.130 --target web`, serves them over `http://127.0.0.1:<port>/` with
       `Content-Type: application/wasm` (`WebAssembly.instantiateStreaming`), and executes 9
       isolated browser-context scenarios per leg plus a standalone `cdylib` check and a negative
       HTTP-404 Wasm load-failure probe in real Headless Chromium.
  2. Deterministic Verifier Self-Tests (`python3 -BOO tools/browser_wasm_runner.py --self-test`):
     - Exercises 21 positive and negative fixtures covering zero-echo failure diagnostics (hex,
       decimal byte arrays, non-integer status fields, and arbitrary guest strings), exact V8 Wasm
       `unreachable` trap and `clathrate_oqs_randombytes` -> `abort` stack-frame validation
       (including generic-space panic frames and unparsed `.wasm` frame rejection), uncaught
       page/console error rejection, skipped/missing scenario rejection, HTTP 404 load-failure
       verification, canonical executable path resolution, mandatory SHA-256 pinning,
       per-invocation re-hashing, archive traversal/symlink guards, and output path confinement.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Callable, NoReturn
import urllib.request


PINNED_WASM_BINDGEN_VERSION = "0.2.130"
PINNED_WASM_BINDGEN_CLI_PREFIX = "wasm-bindgen 0.2.130"
PINNED_PLAYWRIGHT_CORE_VERSION = "1.66.1"
PINNED_PLAYWRIGHT_CORE_TGZ_URL = (
    "https://registry.npmjs.org/playwright-core/-/playwright-core-1.66.1.tgz"
)
PINNED_PLAYWRIGHT_CORE_TGZ_SHA256 = (
    "278b23535e0c0047aba3e773dc6733320afcc029d045664ee56b6e0d272ec743"
)
PINNED_PLAYWRIGHT_CLI_JS_SHA256 = (
    "7c46f799363eee3e0bb7a7d7c870a92316a1601bf6fda780b656df4209542aa9"
)
PINNED_PLAYWRIGHT_INDEX_JS_SHA256 = (
    "a58fb2cec4293e7dcf73c58a179898a4f3986666451a19da4e731fa3af63265b"
)
EXPECTED_CHROMIUM_HEADLESS_SHELL_REVISION = "1260"
CHROMIUM_VERSION = "161.0.8219.4"
# chrome-for-testing-public/161.0.8219.4/<platform>/chrome-headless-shell-<platform>.zip
CHROMIUM_SHA256 = {
    ("Linux", "x86_64"): "f97d08df3502f909fdcaec1d608ae12b3e0e9b461aa9414e6335a43aa1c764ad",
    ("Linux", "aarch64"): "bbef7a14b8e220df7948bbb6679dce49d0471b578047e12dde729b6fdb2c5300",
    ("Darwin", "arm64"): "b2385885acf7cf1ce8623b8e47eb8512b148a5ba48faa821f2da0bbaad70fb3b",
    ("Darwin", "x86_64"): "43260cfe924731b8fd44c20fb51ce3e7c4556026a5d506873082b20e9b70dab3",
    ("Windows", "x86_64"): "d5bdc79c2460b0b3019e206886dee7a8ae7a42f89121d0bc0a26579642ecd5bc",
}
# Sorted JSON map of package-relative POSIX paths to SHA-256, derived from the pinned npm tarball.
PLAYWRIGHT_TREE_SHA256 = "e1b5796b1f069e4ae8378e9eb3263d24923ac6293287bb608ec04e623ab66540"

TARGET_TRIPLE = "wasm32-unknown-unknown"
TEST_PACKAGE = "clathrate-ffi"
TEST_TARGET_NAME = "browser_wasm_runtime"
HARNESS_MARKER = "CLATHRATE_BROWSER_WASM_REPORT "
EXPECTED_BYTE_LENGTHS = [0, 1, 32, 256, 4096]
REQUIRED_SCENARIO_IDS: tuple[str, ...] = (
    "healthy_rust_and_c",
    "js_direct_linear_memory",
    "webcrypto_undefined",
    "webcrypto_getrandomvalues_missing",
    "webcrypto_throws_exception",
    "webcrypto_mid_session_degrade_and_recover",
    "oqs_null_abort_trap",
    "oqs_entropy_fail_zeroize_and_abort_trap",
    "fresh_context_recovery",
)

# Official `wasm-bindgen/wasm-bindgen` 0.2.130 release assets:
# (archive_name, archive_sha256, relative_executable_path, executable_sha256)
PINNED_WASM_BINDGEN_ARCHIVES: dict[tuple[str, str], tuple[str, str, str, str]] = {
    ("Linux", "x86_64"): (
        "wasm-bindgen-0.2.130-x86_64-unknown-linux-musl.tar.gz",
        "9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f",
        "wasm-bindgen-0.2.130-x86_64-unknown-linux-musl/wasm-bindgen",
        "ca4df773020dae87d92b9eadb2b85412bea7a9cf6318ab9999dd119fd9f46931",
    ),
    ("Linux", "aarch64"): (
        "wasm-bindgen-0.2.130-aarch64-unknown-linux-musl.tar.gz",
        "99ffc93ce80081b91632e2b539b782821a8f3439ab0fddc645287462b2f55d3d",
        "wasm-bindgen-0.2.130-aarch64-unknown-linux-musl/wasm-bindgen",
        "cb06762193f62126cf95b6ca811b8976ed2c5250ca2e06e45e33ccab9759de4b",
    ),
    ("Darwin", "arm64"): (
        "wasm-bindgen-0.2.130-aarch64-apple-darwin.tar.gz",
        "b90ddb9357f584b1af897d58ad77e4cce2b48fc17e2a967bc249a87f72809444",
        "wasm-bindgen-0.2.130-aarch64-apple-darwin/wasm-bindgen",
        "8d56b577cb7f45f067a7c072a4c4f08ce894dd0e2d8f6a558dc1f7f0e7d875d2",
    ),
    ("Darwin", "x86_64"): (
        "wasm-bindgen-0.2.130-x86_64-apple-darwin.tar.gz",
        "eb209c115b7cb95832423c1aa3f4d06d6c53f63ef74fc4b6fb79ef0b2eea5f10",
        "wasm-bindgen-0.2.130-x86_64-apple-darwin/wasm-bindgen",
        "6837f391e5b49945a860b08e8547ac90fea75940b6b83165cae6dca064a5e8da",
    ),
    ("Windows", "x86_64"): (
        "wasm-bindgen-0.2.130-x86_64-pc-windows-msvc.tar.gz",
        "844d23f1b56097549b936dd2e0d561fadebc1e8c9e985d5068b6b919654104ad",
        "wasm-bindgen-0.2.130-x86_64-pc-windows-msvc/wasm-bindgen.exe",
        "7260ba9be5cc80e09d72a61160bc52849327c3fb54b64b5ecddf4cf9fb522b38",
    ),
}

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
RAW_HEX_SECRET_RE = re.compile(r"[0-9a-fA-F]{32,}")
BYTE_ARRAY_SECRET_RE = re.compile(
    r"\[\s*(?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+)){7,}\s*\]"
)
V8_EXACT_ABORT_INNER_FRAME_RE = re.compile(
    r"^(?:abort|std\[[0-9a-f]+\]::process::abort|"
    r"std\[[0-9a-f]+\]::sys::pal::[A-Za-z0-9_]+::abort_internal|"
    r"__rustc\[[0-9a-f]+\]::__rust_abort)$"
)

# Self-contained Node Playwright driver script.
# Emits ONLY structured integer/boolean status fields on a single `CLATHRATE_BROWSER_WASM_REPORT`
# line — never raw random bytes, slices, console arguments, or arbitrary exception messages.
V8_STACK_PARSER_JS = r"""
const V8_WASM_FRAME_RE =
  /^\s*at\s+\S+\.wasm\.(.+?)\s+\(http:\/\/127\.0\.0\.1:\d+\/[^()]+\.wasm:wasm-function\[\d+\]:0x[0-9a-fA-F]+\)\s*$/;

function analyzeV8WasmStack(stackText) {
  const raw = String(stackText || "");
  const frames = [];
  let wasmLineCount = 0;
  for (const line of raw.split(/\r?\n/)) {
    if (line.includes(".wasm")) {
      wasmLineCount += 1;
    }
    const m = V8_WASM_FRAME_RE.exec(line);
    if (m) frames.push(m[1]);
  }
  const mentionsPanic = /panicking|rust_begin_unwind|panic_fmt|assert_failed|entered unreachable code/i.test(raw);
  return {
    wasm_frames: frames,
    wasm_line_count: wasmLineCount,
    mentions_panic: mentionsPanic,
  };
}

"""
NODE_PLAYWRIGHT_HARNESS_JS = '"use strict";\n' + V8_STACK_PARSER_JS + r"""
const fs = require("fs");
const http = require("http");
const path = require("path");

function createStaticServer(rootDir) {
  const stats = { wasm_200: 0, js_200: 0, html_200: 0, status_404: 0, other_errors: 0 };
  const resolvedRoot = fs.realpathSync(rootDir);
  const server = http.createServer((req, res) => {
    try {
      const urlObj = new URL(req.url || "/", "http://127.0.0.1");
      if (urlObj.pathname === "/" || urlObj.pathname === "/index.html") {
        stats.html_200 += 1;
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end("<!doctype html><meta charset=utf-8><title>clathrate-wasm-js</title>");
        return;
      }
      const rel = urlObj.pathname.replace(/^\/+/, "");
      if (!rel || rel.includes("..") || rel.includes("/") || rel.includes("\\")) {
        stats.status_404 += 1;
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("not found");
        return;
      }
      const fullPath = path.join(resolvedRoot, rel);
      if (!fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
        stats.status_404 += 1;
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("not found");
        return;
      }
      const body = fs.readFileSync(fullPath);
      if (fullPath.endsWith(".wasm")) {
        stats.wasm_200 += 1;
        res.writeHead(200, {
          "Content-Type": "application/wasm",
          "Cache-Control": "no-store",
        });
        res.end(body);
      } else if (fullPath.endsWith(".js")) {
        stats.js_200 += 1;
        res.writeHead(200, {
          "Content-Type": "text/javascript; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(body);
      } else {
        stats.status_404 += 1;
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("unsupported");
      }
    } catch (_err) {
      stats.other_errors += 1;
      res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("server error");
    }
  });
  return { server, stats };
}

async function withIsolatedPage(browser, baseUrl, initScriptFn, runFn) {
  const context = await browser.newContext();
  let pageErrors = 0;
  let consoleErrors = 0;
  try {
    if (initScriptFn) {
      await context.addInitScript(initScriptFn);
    }
    const page = await context.newPage();
    page.on("pageerror", () => { pageErrors += 1; });
    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors += 1;
    });
    const resp = await page.goto(baseUrl, { waitUntil: "load", timeout: 15000 });
    const navOk = Boolean(resp && resp.status() === 200);
    let timer;
    const deadline = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("scenario timeout")), 30000);
    });
    const body = await Promise.race([runFn(page), deadline]).finally(() => clearTimeout(timer));
    return {
      nav_ok: navOk,
      page_errors: pageErrors,
      console_errors: consoleErrors,
      ...body,
    };
  } finally {
    await context.close();
  }
}

async function runSingleBindgenLeg(browser, legCfg) {
  const { server, stats } = createStaticServer(legCfg.bindgen_dir);
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}/`;
  const jsUrl = `./${legCfg.js_filename}`;
  const scenarios = {};

  try {
    // 1. Healthy WebCrypto: full Rust + C suite inside Chromium.
    scenarios.healthy_rust_and_c = await withIsolatedPage(
      browser,
      baseUrl,
      () => {
        const orig = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
        globalThis.__clathrateRngCalls = 0;
        Object.defineProperty(globalThis.crypto, "getRandomValues", {
          configurable: true,
          writable: true,
          value: function(arr) {
            globalThis.__clathrateRngCalls += 1;
            return orig(arr);
          },
        });
      },
      async (page) => page.evaluate(async (modPath) => {
        const mod = await import(modPath);
        const wasm = await mod.default();
        const startMarker = wasm.clathrate_browser_start_marker();
        const profileCode = wasm.clathrate_browser_profile_code();
        const randCoreCode = wasm.clathrate_browser_rand_core_code();
        const rc = wasm.clathrate_browser_run_healthy_suite();
        return {
          executed: true,
          start_marker: startMarker,
          profile_code: profileCode,
          rand_core_code: randCoreCode,
          suite_rc: rc,
          webcrypto_calls: globalThis.__clathrateRngCalls || 0,
          status: (startMarker === 1 && rc === 0 && globalThis.__clathrateRngCalls > 0) ? "PASS" : "FAIL",
        };
      }, jsUrl)
    );

    // 2. Direct JavaScript calls against Wasm linear memory with sentinel guards.
    scenarios.js_direct_linear_memory = await withIsolatedPage(
      browser,
      baseUrl,
      null,
      async (page) => page.evaluate(async (modPath) => {
        const mod = await import(modPath);
        const wasm = await mod.default();
        const lengths = [0, 1, 32, 256, 4096];
        const guard = 8;
        const handleOutPtr = wasm.clathrate_browser_alloc(8);
        if (!handleOutPtr) return { executed: true, step_rc: -1, status: "FAIL" };

        let handlePtr = 0;
        try {
          const newRc = wasm.clathrate_new(256, 0, 0, handleOutPtr);
          if (newRc !== 0) return { executed: true, step_rc: -2, status: "FAIL" };
          handlePtr = new DataView(wasm.memory.buffer).getUint32(handleOutPtr, true);
          if (!handlePtr) return { executed: true, step_rc: -3, status: "FAIL" };

          const alphaLen = 16;
          const alphaPtr = wasm.clathrate_browser_alloc(alphaLen);
          if (!alphaPtr) return { executed: true, step_rc: -4, status: "FAIL" };
          new Uint8Array(wasm.memory.buffer, alphaPtr, alphaLen).fill(0x33);

          for (const len of lengths) {
            const total = guard + len + guard;
            const region = wasm.clathrate_browser_alloc(total);
            if (!region) return { executed: true, step_rc: -5, status: "FAIL" };
            const mem0 = new Uint8Array(wasm.memory.buffer, region, total);
            mem0.subarray(0, guard).fill(0xA5);
            mem0.subarray(guard, guard + len).fill(0x3C);
            mem0.subarray(guard + len).fill(0x5A);

            const targetPtr = len === 0 ? 0 : (region + guard);
            const genRc = wasm.clathrate_generate(handlePtr, targetPtr, len, alphaPtr, alphaLen);
            const fillRc = wasm.clathrate_fill(targetPtr, len);
            const mem1 = new Uint8Array(wasm.memory.buffer, region, total);
            let guardsIntact = true;
            for (let i = 0; i < guard; i++) {
              if (mem1[i] !== 0xA5 || mem1[guard + len + i] !== 0x5A) guardsIntact = false;
            }
            wasm.clathrate_browser_free(region, total);
            if (genRc !== 0 || fillRc !== 0 || !guardsIntact) {
              wasm.clathrate_browser_free(alphaPtr, alphaLen);
              return { executed: true, step_rc: -6, status: "FAIL" };
            }
          }
          wasm.clathrate_browser_free(alphaPtr, alphaLen);

          // Oversized alpha (> 84 B) from JS must return -3 and zeroize the slice in linear memory.
          const badAlphaPtr = wasm.clathrate_browser_alloc(85);
          const dirtyPtr = wasm.clathrate_browser_alloc(32);
          new Uint8Array(wasm.memory.buffer, badAlphaPtr, 85).fill(0x77);
          new Uint8Array(wasm.memory.buffer, dirtyPtr, 32).fill(0xEE);
          const errRc = wasm.clathrate_generate(handlePtr, dirtyPtr, 32, badAlphaPtr, 85);
          const dirtyView = new Uint8Array(wasm.memory.buffer, dirtyPtr, 32);
          let allZero = true;
          for (let i = 0; i < 32; i++) {
            if (dirtyView[i] !== 0) allZero = false;
          }
          wasm.clathrate_browser_free(badAlphaPtr, 85);
          wasm.clathrate_browser_free(dirtyPtr, 32);
          if (errRc !== -3 || !allZero) {
            return { executed: true, step_rc: -7, status: "FAIL" };
          }
          return {
            executed: true,
            step_rc: 0,
            byte_lengths_verified: lengths,
            status: "PASS",
          };
        } finally {
          if (handlePtr) wasm.clathrate_free(handlePtr);
          wasm.clathrate_browser_free(handleOutPtr, 8);
        }
      }, jsUrl)
    );

    // 3. Controlled fixture: globalThis.crypto is undefined.
    scenarios.webcrypto_undefined = await withIsolatedPage(
      browser,
      baseUrl,
      () => {
        Object.defineProperty(globalThis, "crypto", {
          value: undefined,
          configurable: true,
        });
      },
      async (page) => page.evaluate(async (modPath) => {
        const mod = await import(modPath);
        const wasm = await mod.default();
        const cryptoUndefined = typeof globalThis.crypto === "undefined";
        const startMarker = wasm.clathrate_browser_start_marker();
        const rc = wasm.clathrate_browser_run_unavailable_webcrypto_suite();
        return {
          executed: true,
          crypto_undefined: cryptoUndefined,
          start_marker: startMarker,
          suite_rc: rc,
          status: (cryptoUndefined && startMarker === 1 && rc === 0) ? "PASS" : "FAIL",
        };
      }, jsUrl)
    );

    // 4. Controlled fixture: globalThis.crypto exists, but getRandomValues is missing.
    scenarios.webcrypto_getrandomvalues_missing = await withIsolatedPage(
      browser,
      baseUrl,
      () => {
        Object.defineProperty(globalThis, "crypto", {
          value: {},
          configurable: true,
        });
      },
      async (page) => page.evaluate(async (modPath) => {
        const mod = await import(modPath);
        const wasm = await mod.default();
        const fnMissing = Boolean(globalThis.crypto && typeof globalThis.crypto.getRandomValues === "undefined");
        const rc = wasm.clathrate_browser_run_unavailable_webcrypto_suite();
        return {
          executed: true,
          fn_missing: fnMissing,
          suite_rc: rc,
          status: (fnMissing && rc === 0) ? "PASS" : "FAIL",
        };
      }, jsUrl)
    );

    // 5. Controlled fixture: globalThis.crypto.getRandomValues throws DOMException.
    scenarios.webcrypto_throws_exception = await withIsolatedPage(
      browser,
      baseUrl,
      () => {
        globalThis.__clathrateThrownCount = 0;
        Object.defineProperty(globalThis, "crypto", {
          value: {
            getRandomValues: function() {
              globalThis.__clathrateThrownCount += 1;
              throw new DOMException("Simulated entropy source failure", "OperationError");
            },
          },
          configurable: true,
        });
      },
      async (page) => page.evaluate(async (modPath) => {
        const mod = await import(modPath);
        const wasm = await mod.default();
        const rc = wasm.clathrate_browser_run_unavailable_webcrypto_suite();
        const thrownCount = globalThis.__clathrateThrownCount || 0;
        return {
          executed: true,
          suite_rc: rc,
          thrown_count: thrownCount,
          status: (rc === 0 && thrownCount > 0) ? "PASS" : "FAIL",
        };
      }, jsUrl)
    );

    // 6. Controlled fixture: mid-session WebCrypto degradation + clean recovery.
    scenarios.webcrypto_mid_session_degrade_and_recover = await withIsolatedPage(
      browser,
      baseUrl,
      () => {
        const orig = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
        globalThis.__clathrateMidForceThrow = false;
        globalThis.__clathrateMidThrows = 0;
        Object.defineProperty(globalThis.crypto, "getRandomValues", {
          configurable: true,
          writable: true,
          value: function(arr) {
            if (globalThis.__clathrateMidForceThrow) {
              globalThis.__clathrateMidThrows += 1;
              throw new DOMException("Mid-session WebCrypto fault", "OperationError");
            }
            return orig(arr);
          },
        });
      },
      async (page) => page.evaluate(async (modPath) => {
        const mod = await import(modPath);
        const wasm = await mod.default();
        const initRc = wasm.clathrate_browser_mid_fault_init();
        globalThis.__clathrateMidForceThrow = true;
        const degRc = wasm.clathrate_browser_mid_fault_verify_degraded();
        const midThrows = globalThis.__clathrateMidThrows || 0;
        globalThis.__clathrateMidForceThrow = false;
        const recRc = wasm.clathrate_browser_mid_fault_verify_recovered();
        return {
          executed: true,
          init_rc: initRc,
          degraded_rc: degRc,
          recovered_rc: recRc,
          mid_throws: midThrows,
          status: (initRc === 0 && degRc === 0 && recRc === 0 && midThrows > 0) ? "PASS" : "FAIL",
        };
      }, jsUrl)
    );

    // 7. Fail-closed WebAssembly `unreachable` trap on `clathrate_oqs_randombytes(NULL, 16)`.
    const nullTrapRaw = await withIsolatedPage(
      browser,
      baseUrl,
      null,
      async (page) => page.evaluate(async (modPath) => {
        const mod = await import(modPath);
        const wasm = await mod.default();
        try {
          wasm.clathrate_oqs_randombytes(0, 16);
          return {
            executed: true,
            trapped: false,
            returned_unexpectedly: true,
            is_wasm_runtime_error: false,
            error_name: "",
            error_message: "",
            raw_stack: "",
          };
        } catch (err) {
          return {
            executed: true,
            trapped: true,
            returned_unexpectedly: false,
            is_wasm_runtime_error: err instanceof WebAssembly.RuntimeError,
            error_name: String(err && err.name || ""),
            error_message: String(err && err.message || ""),
            raw_stack: String(err && err.stack || ""),
          };
        }
      }, jsUrl)
    );
    const nullStackInfo = analyzeV8WasmStack(nullTrapRaw.raw_stack);
    scenarios.oqs_null_abort_trap = {
      nav_ok: nullTrapRaw.nav_ok,
      page_errors: nullTrapRaw.page_errors,
      console_errors: nullTrapRaw.console_errors,
      executed: nullTrapRaw.executed,
      trapped: nullTrapRaw.trapped,
      returned_unexpectedly: nullTrapRaw.returned_unexpectedly,
      is_wasm_runtime_error: nullTrapRaw.is_wasm_runtime_error,
      exact_runtime_error_name: nullTrapRaw.error_name === "RuntimeError",
      exact_unreachable_message: nullTrapRaw.error_message === "unreachable",
      mentions_panic: nullStackInfo.mentions_panic,
      wasm_line_count: nullStackInfo.wasm_line_count,
      wasm_frames: nullStackInfo.wasm_frames,
      status: "PASS",
    };

    // 8. Fail-closed zeroize + WebAssembly `unreachable` trap on `clathrate_oqs_randombytes(ptr, 32)`
    //    when WebCrypto is unavailable.
    const entTrapRaw = await withIsolatedPage(
      browser,
      baseUrl,
      () => {
        Object.defineProperty(globalThis, "crypto", {
          value: undefined,
          configurable: true,
        });
      },
      async (page) => page.evaluate(async (modPath) => {
        const mod = await import(modPath);
        const wasm = await mod.default();
        const ptr = wasm.clathrate_browser_alloc(32);
        if (!ptr) {
          return {
            executed: true,
            trapped: false,
            returned_unexpectedly: false,
            zeroized_before_abort: false,
            is_wasm_runtime_error: false,
            error_name: "",
            error_message: "",
            raw_stack: "",
          };
        }
        new Uint8Array(wasm.memory.buffer, ptr, 32).fill(0xCC);
        try {
          wasm.clathrate_oqs_randombytes(ptr, 32);
          return {
            executed: true,
            trapped: false,
            returned_unexpectedly: true,
            zeroized_before_abort: false,
            is_wasm_runtime_error: false,
            error_name: "",
            error_message: "",
            raw_stack: "",
          };
        } catch (err) {
          const after = new Uint8Array(wasm.memory.buffer, ptr, 32);
          let allZero = true;
          for (let i = 0; i < 32; i++) {
            if (after[i] !== 0) allZero = false;
          }
          return {
            executed: true,
            trapped: true,
            returned_unexpectedly: false,
            zeroized_before_abort: allZero,
            is_wasm_runtime_error: err instanceof WebAssembly.RuntimeError,
            error_name: String(err && err.name || ""),
            error_message: String(err && err.message || ""),
            raw_stack: String(err && err.stack || ""),
          };
        }
      }, jsUrl)
    );
    const entStackInfo = analyzeV8WasmStack(entTrapRaw.raw_stack);
    scenarios.oqs_entropy_fail_zeroize_and_abort_trap = {
      nav_ok: entTrapRaw.nav_ok,
      page_errors: entTrapRaw.page_errors,
      console_errors: entTrapRaw.console_errors,
      executed: entTrapRaw.executed,
      trapped: entTrapRaw.trapped,
      returned_unexpectedly: entTrapRaw.returned_unexpectedly,
      zeroized_before_abort: entTrapRaw.zeroized_before_abort,
      is_wasm_runtime_error: entTrapRaw.is_wasm_runtime_error,
      exact_runtime_error_name: entTrapRaw.error_name === "RuntimeError",
      exact_unreachable_message: entTrapRaw.error_message === "unreachable",
      mentions_panic: entStackInfo.mentions_panic,
      wasm_line_count: entStackInfo.wasm_line_count,
      wasm_frames: entStackInfo.wasm_frames,
      status: "PASS",
    };

    // 9. Fresh healthy browser context after fault/trap contexts succeeds cleanly.
    scenarios.fresh_context_recovery = await withIsolatedPage(
      browser,
      baseUrl,
      null,
      async (page) => page.evaluate(async (modPath) => {
        const mod = await import(modPath);
        const wasm = await mod.default();
        const rc = wasm.clathrate_browser_run_healthy_suite();
        return {
          executed: true,
          suite_rc: rc,
          status: rc === 0 ? "PASS" : "FAIL",
        };
      }, jsUrl)
    );

    return {
      http_stats: stats,
      scenarios,
    };
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function runStandaloneCdylibAndNegativeLoadProbe(browser, cdylibCfg) {
  const { server, stats } = createStaticServer(cdylibCfg.bindgen_dir);
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}/`;
  const jsUrl = `./${cdylibCfg.js_filename}`;

  try {
    const healthyCdylib = await withIsolatedPage(
      browser,
      baseUrl,
      null,
      async (page) => page.evaluate(async (modPath) => {
        const mod = await import(modPath);
        const wasm = await mod.default();
        const reseedOk = wasm.clathrate_reseed();
        const fillZeroOk = wasm.clathrate_fill(0, 0);
        const fillNullErr = wasm.clathrate_fill(0, 16);
        return {
          executed: true,
          reseed_rc: reseedOk,
          fill_zero_rc: fillZeroOk,
          fill_null_rc: fillNullErr,
          status: (reseedOk === 0 && fillZeroOk === 0 && fillNullErr === -1) ? "PASS" : "FAIL",
        };
      }, jsUrl)
    );

    const noCryptoCdylib = await withIsolatedPage(
      browser,
      baseUrl,
      () => {
        Object.defineProperty(globalThis, "crypto", {
          value: undefined,
          configurable: true,
        });
      },
      async (page) => page.evaluate(async (modPath) => {
        const mod = await import(modPath);
        const wasm = await mod.default();
        const reseedErr = wasm.clathrate_reseed();
        return {
          executed: true,
          reseed_rc: reseedErr,
          status: reseedErr === -5 ? "PASS" : "FAIL",
        };
      }, jsUrl)
    );

    const cdylibTrapRaw = await withIsolatedPage(
      browser,
      baseUrl,
      null,
      async (page) => page.evaluate(async (modPath) => {
        const mod = await import(modPath);
        const wasm = await mod.default();
        try {
          wasm.clathrate_oqs_randombytes(0, 16);
          return {
            executed: true,
            trapped: false,
            returned_unexpectedly: true,
            is_wasm_runtime_error: false,
            error_name: "",
            error_message: "",
            raw_stack: "",
          };
        } catch (err) {
          return {
            executed: true,
            trapped: true,
            returned_unexpectedly: false,
            is_wasm_runtime_error: err instanceof WebAssembly.RuntimeError,
            error_name: String(err && err.name || ""),
            error_message: String(err && err.message || ""),
            raw_stack: String(err && err.stack || ""),
          };
        }
      }, jsUrl)
    );

    // Negative load-failure probe: requesting a missing `.wasm` asset must reject (HTTP 404).
    const before404 = stats.status_404;
    const missingLoad = await withIsolatedPage(
      browser,
      baseUrl,
      null,
      async (page) => page.evaluate(async (modPath) => {
        const mod = await import(modPath);
        try {
          await mod.default({ module_or_path: "./missing_nonexistent_bg.wasm" });
          return { executed: true, load_rejected: false };
        } catch (_err) {
          return { executed: true, load_rejected: true };
        }
      }, jsUrl)
    );
    const after404 = stats.status_404;

    const cdylibStackInfo = analyzeV8WasmStack(cdylibTrapRaw.raw_stack);
    return {
      healthy: healthyCdylib,
      no_crypto: noCryptoCdylib,
      abort_trap: {
        nav_ok: cdylibTrapRaw.nav_ok,
        page_errors: cdylibTrapRaw.page_errors,
        console_errors: cdylibTrapRaw.console_errors,
        executed: cdylibTrapRaw.executed,
        trapped: cdylibTrapRaw.trapped,
        returned_unexpectedly: cdylibTrapRaw.returned_unexpectedly,
        is_wasm_runtime_error: cdylibTrapRaw.is_wasm_runtime_error,
        exact_runtime_error_name: cdylibTrapRaw.error_name === "RuntimeError",
        exact_unreachable_message: cdylibTrapRaw.error_message === "unreachable",
        mentions_panic: cdylibStackInfo.mentions_panic,
        wasm_line_count: cdylibStackInfo.wasm_line_count,
        wasm_frames: cdylibStackInfo.wasm_frames,
        status: "PASS",
      },
      negative_missing_wasm_load: {
        nav_ok: missingLoad.nav_ok,
        executed: missingLoad.executed,
        load_rejected: missingLoad.load_rejected,
        http_404_delta: after404 - before404,
      },
      http_stats: stats,
    };
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

(async () => {
  const cfgPath = process.argv[2];
  const cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
  const { chromium } = require(cfg.playwright_package_dir);
  const browser = await chromium.launch({
    headless: true,
    executablePath: cfg.chromium_executable_path,
  });
  try {
    const browserVersion = browser.version();
    if (browserVersion !== cfg.browser_version) {
      process.exitCode = 2;
      return;
    }
    const legsOut = [];
    for (const leg of cfg.legs) {
      const legRes = await runSingleBindgenLeg(browser, leg);
      legsOut.push({
        profile: leg.profile,
        rand_core_enabled: leg.rand_core_enabled,
        ...legRes,
      });
    }
    const cdylibOut = await runStandaloneCdylibAndNegativeLoadProbe(browser, cfg.cdylib);
    const report = {
      schema_version: 1,
      issue: 22,
      browser_engine: "chromium",
      browser_version: browserVersion,
      legs: legsOut,
      standalone_cdylib: cdylibOut,
    };
    process.stdout.write("CLATHRATE_BROWSER_WASM_REPORT " + JSON.stringify(report) + "\n");
  } finally {
    await browser.close();
  }
})().catch(() => {
  process.exit(1);
});
"""


class BrowserWasmRunnerError(RuntimeError):
    """Raised on any browser WASM build, runtime, WebCrypto contract, trap, or pin failure."""

    def __init__(self, category: str, detail: str) -> None:
        super().__init__(f"[{category}] {detail}")
        self.category = category
        self.detail = detail


def _fail(category: str, detail: str) -> NoReturn:
    raise BrowserWasmRunnerError(category, detail)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _summarize_subprocess_failure(*, returncode: int, stdout: str, stderr: str) -> str:
    """Return zero-echo structural counts without copying guest or browser text."""
    return (
        f"returncode={returncode}, stdout_lines={len(stdout.splitlines())}, "
        f"stderr_lines={len(stderr.splitlines())}"
    )


def _normalize_host_key(sys_name: str, machine: str) -> tuple[str, str]:
    mach_lower = machine.lower()
    if sys_name == "Linux":
        if mach_lower in ("x86_64", "amd64"):
            return ("Linux", "x86_64")
        if mach_lower in ("aarch64", "arm64"):
            return ("Linux", "aarch64")
    elif sys_name == "Darwin":
        if mach_lower in ("arm64", "aarch64"):
            return ("Darwin", "arm64")
        if mach_lower in ("x86_64", "amd64"):
            return ("Darwin", "x86_64")
    elif sys_name == "Windows":
        if mach_lower in ("amd64", "x86_64"):
            return ("Windows", "x86_64")
    return (sys_name, machine)


def extract_tar_gz_safely(archive_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with tarfile.open(archive_path, "r:gz") as tf:
        for member in tf.getmembers():
            member_path = Path(member.name)
            if member_path.is_absolute() or ".." in member_path.parts:
                _fail("UNSAFE_ARCHIVE_MEMBER", f"Refusing traversal member in {archive_path.name}.")
            member_dest = (dest_dir / member.name).resolve()
            if not member_dest.is_relative_to(dest_resolved) or member.issym() or member.islnk():
                _fail(
                    "UNSAFE_ARCHIVE_MEMBER",
                    f"Refusing archive member escaping cache or using links in {archive_path.name}.",
                )
        if "filter" in tarfile.TarFile.extractall.__code__.co_varnames:
            tf.extractall(dest_dir, filter="data")
        else:
            tf.extractall(dest_dir)


def run_verified_executable(
    exe_path: Path,
    expected_sha256: str,
    args: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    extra_file_pins: tuple[tuple[Path, str], ...] = (),
) -> subprocess.CompletedProcess[str]:
    """Canonicalize `exe_path` to an absolute path and verify SHA-256 pins immediately before spawn."""
    resolved_exe = exe_path.expanduser().resolve(strict=False)
    if not resolved_exe.is_absolute() or not resolved_exe.is_file():
        _fail("MISSING_PINNED_EXECUTABLE", f"Executable missing before invocation: {resolved_exe.name}")
    actual_sha = _sha256_file(resolved_exe)
    if actual_sha != expected_sha256:
        _fail(
            "EXECUTABLE_SHA256_MISMATCH",
            f"SHA-256 mismatch before spawning {resolved_exe.name}: expected {expected_sha256}, got {actual_sha}.",
        )
    for pinned_file, pinned_sha in extra_file_pins:
        resolved_file = pinned_file.expanduser().resolve(strict=False)
        if not resolved_file.is_file():
            _fail("MISSING_PINNED_FILE", f"Pinned file missing before invocation: {resolved_file.name}")
        got_sha = _sha256_file(resolved_file)
        if got_sha != pinned_sha:
            _fail(
                "PINNED_FILE_SHA256_MISMATCH",
                f"SHA-256 mismatch for {resolved_file.name}: expected {pinned_sha}, got {got_sha}.",
            )
    try:
        return subprocess.run(
            [str(resolved_exe), *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=300
        )
    except subprocess.TimeoutExpired:
        _fail("PROCESS_TIMEOUT", "Browser tooling exceeded the 300-second deadline.")


def ensure_pinned_wasm_bindgen(
    repo_root: Path,
    explicit_bin: Path | None = None,
    *,
    expected_explicit_sha256: str | None = None,
) -> tuple[Path, str, bool]:
    host_key = _normalize_host_key(platform.system(), platform.machine())
    cache_root = (repo_root / "target" / "wasm-bindgen-bin").resolve(strict=False)

    if explicit_bin is not None:
        resolved_bin = explicit_bin.expanduser().resolve(strict=False)
        if not resolved_bin.is_absolute() or not resolved_bin.is_file():
            _fail("MISSING_WASM_BINDGEN_BINARY", "Specified --wasm-bindgen-bin does not exist.")
        req_sha = expected_explicit_sha256 or os.environ.get("CLATHRATE_WASM_BINDGEN_SHA256")
        if req_sha is None and resolved_bin.is_relative_to(cache_root) and host_key in PINNED_WASM_BINDGEN_ARCHIVES:
            req_sha = PINNED_WASM_BINDGEN_ARCHIVES[host_key][3]
        if req_sha is None:
            _fail(
                "MISSING_WASM_BINDGEN_SHA256_PIN",
                "Passing --wasm-bindgen-bin outside target/wasm-bindgen-bin requires "
                "--wasm-bindgen-sha256 (or CLATHRATE_WASM_BINDGEN_SHA256).",
            )
        if not HEX64_RE.fullmatch(req_sha):
            _fail("INVALID_WASM_BINDGEN_SHA256_PIN", "Expected 64 lowercase hex chars for wasm-bindgen SHA-256.")
        actual_sha = _sha256_file(resolved_bin)
        if actual_sha != req_sha:
            _fail(
                "EXECUTABLE_SHA256_MISMATCH",
                f"wasm-bindgen SHA-256 mismatch: expected {req_sha}, got {actual_sha}.",
            )
        is_pinned = (
            host_key in PINNED_WASM_BINDGEN_ARCHIVES
            and actual_sha == PINNED_WASM_BINDGEN_ARCHIVES[host_key][3]
        )
        return (resolved_bin, req_sha, is_pinned)

    if host_key not in PINNED_WASM_BINDGEN_ARCHIVES:
        _fail(
            "UNSUPPORTED_WASM_BINDGEN_HOST",
            f"No pinned wasm-bindgen {PINNED_WASM_BINDGEN_VERSION} archive registered for {host_key}.",
        )

    archive_name, expected_arc_sha, rel_exe, expected_exe_sha = PINNED_WASM_BINDGEN_ARCHIVES[host_key]
    cache_dir = (repo_root / "target" / "wasm-bindgen-bin" / PINNED_WASM_BINDGEN_VERSION).resolve(strict=False)
    bin_path = (cache_dir / rel_exe).resolve(strict=False)

    if not bin_path.is_file():
        cache_dir.mkdir(parents=True, exist_ok=True)
        archive_path = cache_dir / archive_name
        url = (
            f"https://github.com/wasm-bindgen/wasm-bindgen/releases/download/"
            f"{PINNED_WASM_BINDGEN_VERSION}/{archive_name}"
        )
        try:
            with urllib.request.urlopen(url, timeout=90) as resp:
                payload = resp.read()
        except Exception as exc:
            _fail("WASM_BINDGEN_DOWNLOAD_FAILED", f"Failed to download {archive_name} ({type(exc).__name__}).")
        actual_arc_sha = _sha256_bytes(payload)
        if actual_arc_sha != expected_arc_sha:
            _fail(
                "WASM_BINDGEN_ARCHIVE_SHA256_MISMATCH",
                f"Archive SHA-256 mismatch for {archive_name}: expected {expected_arc_sha}, got {actual_arc_sha}.",
            )
        archive_path.write_bytes(payload)
        extract_tar_gz_safely(archive_path, cache_dir)
        bin_path = (cache_dir / rel_exe).resolve(strict=False)
        if os.name != "nt" and bin_path.is_file():
            bin_path.chmod(0o755)

    if not bin_path.is_absolute() or not bin_path.is_file():
        _fail("MISSING_WASM_BINDGEN_BINARY", "Extracted wasm-bindgen executable missing.")
    actual_exe_sha = _sha256_file(bin_path)
    if actual_exe_sha != expected_exe_sha:
        _fail(
            "EXECUTABLE_SHA256_MISMATCH",
            f"Cached wasm-bindgen SHA-256 mismatch: expected {expected_exe_sha}, got {actual_exe_sha}.",
        )
    return (bin_path, expected_exe_sha, True)


def resolve_verified_node(
    explicit_node: Path | None = None,
    *,
    expected_node_sha256: str | None = None,
) -> tuple[Path, str]:
    if explicit_node is not None:
        resolved = explicit_node.expanduser().resolve(strict=False)
        if not resolved.is_absolute() or not resolved.is_file():
            _fail("MISSING_NODE_BINARY", "Specified --node-bin does not exist.")
        req_sha = expected_node_sha256 or os.environ.get("CLATHRATE_NODE_SHA256")
        if req_sha is None:
            _fail(
                "MISSING_NODE_SHA256_PIN",
                "Passing --node-bin requires --node-sha256 (or CLATHRATE_NODE_SHA256).",
            )
        if not HEX64_RE.fullmatch(req_sha):
            _fail("INVALID_NODE_SHA256_PIN", "Expected 64 lowercase hex chars for --node-sha256.")
        actual_sha = _sha256_file(resolved)
        if actual_sha != req_sha:
            _fail("EXECUTABLE_SHA256_MISMATCH", f"Node SHA-256 mismatch: expected {req_sha}, got {actual_sha}.")
        return (resolved, req_sha)

    found = shutil.which("node")
    if found is None:
        _fail("MISSING_NODE_BINARY", "`node` executable not found in PATH.")
    resolved = Path(found).expanduser().resolve(strict=False)
    if not resolved.is_absolute() or not resolved.is_file():
        _fail("MISSING_NODE_BINARY", "Resolved `node` path is not a regular file.")
    return (resolved, _sha256_file(resolved))


def _verify_playwright_tree(pkg_dir: Path) -> None:
    files = {}
    for entry in pkg_dir.rglob("*"):
        if entry.is_symlink() or not (entry.is_file() or entry.is_dir()):
            _fail("PINNED_FILE_SHA256_MISMATCH", "Unexpected Playwright package entry.")
        if entry.is_file():
            files[entry.relative_to(pkg_dir).as_posix()] = _sha256_file(entry)
    if _sha256_bytes(json.dumps(files, sort_keys=True).encode()) != PLAYWRIGHT_TREE_SHA256:
        _fail("PINNED_FILE_SHA256_MISMATCH", "Playwright package differs from the pinned archive.")


def ensure_pinned_playwright_core(repo_root: Path) -> tuple[Path, Path, Path]:
    cache_dir = (repo_root / "target" / "playwright-cache" / PINNED_PLAYWRIGHT_CORE_VERSION).resolve(strict=False)
    pkg_dir = (cache_dir / "package").resolve(strict=False)
    cli_js = (pkg_dir / "cli.js").resolve(strict=False)
    index_js = (pkg_dir / "index.js").resolve(strict=False)
    browsers_json = (pkg_dir / "browsers.json").resolve(strict=False)

    if not pkg_dir.exists():
        cache_dir.mkdir(parents=True, exist_ok=True)
        tgz_path = cache_dir / f"playwright-core-{PINNED_PLAYWRIGHT_CORE_VERSION}.tgz"
        try:
            with urllib.request.urlopen(PINNED_PLAYWRIGHT_CORE_TGZ_URL, timeout=90) as resp:
                payload = resp.read()
        except Exception as exc:
            _fail("PLAYWRIGHT_DOWNLOAD_FAILED", f"Failed to download playwright-core tarball ({type(exc).__name__}).")
        actual_tgz_sha = _sha256_bytes(payload)
        if actual_tgz_sha != PINNED_PLAYWRIGHT_CORE_TGZ_SHA256:
            _fail(
                "PLAYWRIGHT_ARCHIVE_SHA256_MISMATCH",
                f"playwright-core tarball SHA-256 mismatch: expected {PINNED_PLAYWRIGHT_CORE_TGZ_SHA256}, got {actual_tgz_sha}.",
            )
        tgz_path.write_bytes(payload)
        extract_tar_gz_safely(tgz_path, cache_dir)

    _verify_playwright_tree(pkg_dir)
    if _sha256_file(cli_js) != PINNED_PLAYWRIGHT_CLI_JS_SHA256:
        _fail("PINNED_FILE_SHA256_MISMATCH", "playwright-core cli.js SHA-256 mismatch.")
    if _sha256_file(index_js) != PINNED_PLAYWRIGHT_INDEX_JS_SHA256:
        _fail("PINNED_FILE_SHA256_MISMATCH", "playwright-core index.js SHA-256 mismatch.")

    bmeta = json.loads(browsers_json.read_text(encoding="utf-8"))
    shell_entries = [
        b for b in (bmeta.get("browsers") or []) if b.get("name") == "chromium-headless-shell"
    ]
    if len(shell_entries) != 1 or str(shell_entries[0].get("revision")) != EXPECTED_CHROMIUM_HEADLESS_SHELL_REVISION:
        _fail("PLAYWRIGHT_BROWSER_PIN_MISMATCH", "Unexpected chromium-headless-shell revision in browsers.json.")

    return (pkg_dir, cli_js, index_js)


def ensure_chromium_executable(
    repo_root: Path,
    *,
    node_bin: Path,
    node_sha256: str,
    cli_js: Path,
    index_js: Path,
    explicit_chromium_bin: Path | None = None,
    expected_chromium_sha256: str | None = None,
) -> tuple[Path, str]:
    if explicit_chromium_bin is not None:
        resolved = explicit_chromium_bin.expanduser().resolve(strict=False)
        if not resolved.is_absolute() or not resolved.is_file():
            _fail("MISSING_CHROMIUM_BINARY", "Specified --chromium-bin does not exist.")
        req_sha = expected_chromium_sha256 or os.environ.get("CLATHRATE_CHROMIUM_SHA256")
        if req_sha is None:
            _fail(
                "MISSING_CHROMIUM_SHA256_PIN",
                "Passing --chromium-bin requires --chromium-sha256 (or CLATHRATE_CHROMIUM_SHA256).",
            )
        if not HEX64_RE.fullmatch(req_sha):
            _fail("INVALID_CHROMIUM_SHA256_PIN", "Expected 64 lowercase hex chars for --chromium-sha256.")
        actual_sha = _sha256_file(resolved)
        if actual_sha != req_sha:
            _fail(
                "EXECUTABLE_SHA256_MISMATCH",
                f"Chromium SHA-256 mismatch: expected {req_sha}, got {actual_sha}.",
            )
        return (resolved, req_sha)

    expected_sha = CHROMIUM_SHA256.get(_normalize_host_key(platform.system(), platform.machine()))
    if expected_sha is None:
        _fail("UNSUPPORTED_CHROMIUM_HOST", "Supply --chromium-bin and --chromium-sha256 on this host.")
    browsers_dir = (repo_root / "target" / "playwright-browsers").resolve(strict=False)
    browsers_dir.mkdir(parents=True, exist_ok=True)
    pw_env = dict(os.environ)
    pw_env["PLAYWRIGHT_BROWSERS_PATH"] = str(browsers_dir)
    pw_pins = (
        (cli_js, PINNED_PLAYWRIGHT_CLI_JS_SHA256),
        (index_js, PINNED_PLAYWRIGHT_INDEX_JS_SHA256),
    )

    def _query_headless_shell_path() -> Path | None:
        rev_dir = (
            browsers_dir / f"chromium_headless_shell-{EXPECTED_CHROMIUM_HEADLESS_SHELL_REVISION}"
        ).resolve(strict=False)
        if not rev_dir.is_dir():
            return None
        exe_name = "chrome-headless-shell.exe" if os.name == "nt" else "chrome-headless-shell"
        matches = [
            p.resolve(strict=False)
            for p in rev_dir.rglob(exe_name)
            if p.is_file() and not p.is_symlink()
        ]
        if len(matches) != 1:
            return None
        cand = matches[0]
        return cand if (cand.is_absolute() and cand.is_relative_to(browsers_dir)) else None

    exe_path = _query_headless_shell_path()
    if exe_path is None:
        inst_res = run_verified_executable(
            node_bin,
            node_sha256,
            [str(cli_js), "install", "chromium-headless-shell"],
            cwd=repo_root,
            env=pw_env,
            extra_file_pins=pw_pins,
        )
        if inst_res.returncode != 0:
            _fail(
                "CHROMIUM_INSTALL_FAILED",
                f"Playwright chromium-headless-shell install failed ({_summarize_subprocess_failure(returncode=inst_res.returncode, stdout=inst_res.stdout, stderr=inst_res.stderr)}).",
            )
        exe_path = _query_headless_shell_path()

    if exe_path is None:
        _fail("MISSING_CHROMIUM_BINARY", "Playwright chromium-headless-shell executable missing under target/playwright-browsers.")

    if _sha256_file(exe_path) != expected_sha:
        _fail("EXECUTABLE_SHA256_MISMATCH", "Chromium does not match the pinned Chrome Headless Shell.")
    return (exe_path, expected_sha)


def resolve_confined_json_out(repo_root: Path, raw_path: str) -> Path:
    trimmed = raw_path.strip()
    if not trimmed:
        _fail("UNSAFE_JSON_OUT_PATH", "--json-out path must not be empty.")
    cand = Path(trimmed)
    if ".." in cand.parts:
        _fail("UNSAFE_JSON_OUT_PATH", "--json-out must not contain '..' parent traversal components.")
    joined = cand if cand.is_absolute() else (repo_root / cand)
    parent_resolved = joined.parent.resolve() if joined.parent.exists() else joined.resolve().parent
    target_root = (repo_root / "target").resolve()
    tmp_root = Path(tempfile.gettempdir()).resolve()
    if not (parent_resolved.is_relative_to(target_root) or parent_resolved.is_relative_to(tmp_root)):
        _fail(
            "UNSAFE_JSON_OUT_PATH",
            "Output JSON path must reside under workspace target/ or system temp directory.",
        )
    return joined


def parse_cargo_wasm_artifact(jsonl_stdout: str, *, target_name: str, is_test: bool) -> Path:
    candidates: list[Path] = []
    for raw_line in jsonl_stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            _fail("INVALID_CARGO_JSON_MESSAGE", f"Malformed cargo JSONL line (pos={exc.pos}).")
        if msg.get("reason") != "compiler-artifact":
            continue
        tgt = msg.get("target") or {}
        profile = msg.get("profile") or {}
        if tgt.get("name") != target_name or bool(profile.get("test")) is not is_test:
            continue
        if is_test:
            exe = msg.get("executable")
            if isinstance(exe, str) and exe.endswith(".wasm"):
                candidates.append(Path(exe))
        else:
            for fn in msg.get("filenames") or []:
                if isinstance(fn, str) and fn.endswith(".wasm"):
                    candidates.append(Path(fn))

    if len(candidates) != 1:
        _fail(
            "MISSING_BROWSER_WASM_ARTIFACT",
            f"Expected exactly 1 {target_name}.wasm artifact (is_test={is_test}), found {len(candidates)}.",
        )
    wasm_path = candidates[0].resolve(strict=False)
    if not wasm_path.is_file():
        _fail("MISSING_BROWSER_WASM_ARTIFACT", f"Compiled Wasm artifact missing on disk: {wasm_path.name}")
    return wasm_path


def _matches(record: dict[str, Any], **fields: object) -> bool:
    return all(type(record.get(key)) is type(value) and record[key] == value for key, value in fields.items())


def _positive_count(value: object) -> bool:
    return type(value) is int and 0 < value <= 2**53 - 1


def _check_http(stats: object, pages: int, missing: int = 0) -> None:
    if not isinstance(stats, dict) or not _matches(
        stats, html_200=pages, js_200=pages, wasm_200=pages - missing, status_404=missing, other_errors=0
    ):
        _fail("BROWSER_WASM_LOAD_FAILURE", "HTTP counts do not match the expected browser scenarios.")


def validate_v8_oqs_abort_trap(
    trap_obj: Any,
    *,
    require_zeroized_before_abort: bool,
    expected_profile: str,
) -> None:
    if not isinstance(trap_obj, dict):
        _fail("TRAP_PROBE_DID_NOT_TRAP", "Trap probe record is not a JSON object.")
    if (
        trap_obj.get("nav_ok") is not True
        or not _matches(trap_obj, page_errors=0, console_errors=0, status="PASS")
        or trap_obj.get("executed") is not True
    ):
        _fail("UNEXPECTED_BROWSER_RUNTIME_ERROR", "Trap probe page experienced navigation or uncaught console/page errors.")
    if trap_obj.get("returned_unexpectedly") is not False or trap_obj.get("trapped") is not True:
        _fail("TRAP_PROBE_DID_NOT_TRAP", "`clathrate_oqs_randombytes` returned instead of trapping.")
    if (
        trap_obj.get("is_wasm_runtime_error") is not True
        or trap_obj.get("exact_runtime_error_name") is not True
        or trap_obj.get("exact_unreachable_message") is not True
        or trap_obj.get("mentions_panic") is not False
    ):
        _fail("TRAP_PROBE_DID_NOT_TRAP", "Caught exception was not a panic-free `WebAssembly.RuntimeError: unreachable` abort trap.")
    if require_zeroized_before_abort and trap_obj.get("zeroized_before_abort") is not True:
        _fail("TRAP_PROBE_DID_NOT_TRAP", "Output buffer was not zeroized before `clathrate_oqs_randombytes` abort.")

    frames = trap_obj.get("wasm_frames")
    wasm_line_count = trap_obj.get("wasm_line_count")
    if (
        not isinstance(frames, list)
        or not frames
        or not all(isinstance(f, str) for f in frames)
        or type(wasm_line_count) is not int
        or wasm_line_count != len(frames)
    ):
        _fail("TRAP_PROBE_DID_NOT_TRAP", "Missing or unparsed V8 WebAssembly stack frames on abort trap.")

    if expected_profile == "debug" and len(frames) < 2:
        _fail("TRAP_PROBE_DID_NOT_TRAP", "Debug build abort trap lacked inner `std::process::abort` frame.")

    # Outermost Wasm frame invoked from JS must be `clathrate_oqs_randombytes`; any inner frames
    # must match exact Rust/Wasm abort symbols and never panic or unrelated helper frames.
    if frames[-1] != "clathrate_oqs_randombytes":
        _fail("TRAP_PROBE_DID_NOT_TRAP", "Outermost Wasm trap frame was not `clathrate_oqs_randombytes`.")
    for inner_sym in frames[:-1]:
        if V8_EXACT_ABORT_INNER_FRAME_RE.fullmatch(inner_sym) is None:
            _fail("TRAP_PROBE_DID_NOT_TRAP", "Inner Wasm trap frame did not match an exact abort symbol.")


def validate_browser_harness_output(
    *,
    returncode: int,
    stdout: str,
    stderr: str,
    expected_legs: list[tuple[str, bool]],
) -> dict[str, Any]:
    combined = f"{stdout}\n{stderr}"
    if returncode != 0:
        _fail(
            "BROWSER_HARNESS_PROCESS_FAILED",
            f"Playwright browser harness failed ({_summarize_subprocess_failure(returncode=returncode, stdout=stdout, stderr=stderr)}).",
        )

    hex_match = RAW_HEX_SECRET_RE.search(combined)
    if hex_match is not None:
        _fail(
            "SECRET_MATERIAL_LEAK_DETECTED",
            f"Unexpected >=32-hex substring in browser harness output (len={len(hex_match.group(0))}).",
        )

    non_report_lines = "\n".join(
        ln for ln in combined.splitlines() if not ln.startswith(HARNESS_MARKER)
    )
    arr_match = BYTE_ARRAY_SECRET_RE.search(non_report_lines)
    if arr_match is not None:
        _fail(
            "SECRET_MATERIAL_LEAK_DETECTED",
            f"Unexpected numeric byte-array literal in browser harness output (len={len(arr_match.group(0))}).",
        )

    report_lines = [ln for ln in stdout.splitlines() if ln.startswith(HARNESS_MARKER)]
    if len(report_lines) != 1:
        _fail(
            "MISSING_BROWSER_EXECUTION_EVIDENCE",
            f"Expected exactly 1 {HARNESS_MARKER.strip()} record, found {len(report_lines)}.",
        )

    raw_json = report_lines[0][len(HARNESS_MARKER) :].strip()
    try:
        report = json.loads(raw_json)
    except (ValueError, RecursionError):
        _fail("INVALID_BROWSER_REPORT_JSON", "Malformed browser report JSON.")

    if not isinstance(report, dict):
        _fail("INVALID_BROWSER_REPORT_SCHEMA", "Browser report root must be a JSON object.")

    if not _matches(
        report, schema_version=1, issue=22, browser_engine="chromium", browser_version=CHROMIUM_VERSION
    ):
        _fail("INVALID_BROWSER_REPORT_SCHEMA", "Invalid browser report header or browser_version format.")

    legs = report.get("legs")
    if not isinstance(legs, list) or len(legs) != len(expected_legs):
        _fail(
            "MISSING_BROWSER_EXECUTION_EVIDENCE",
            f"Expected {len(expected_legs)} executed build legs, got {len(legs) if isinstance(legs, list) else 0}.",
        )

    for (exp_profile, exp_rc), leg in zip(expected_legs, legs, strict=True):
        if not isinstance(leg, dict):
            _fail("INVALID_BROWSER_REPORT_SCHEMA", "Build leg entry must be a JSON object.")
        if leg.get("profile") != exp_profile or leg.get("rand_core_enabled") is not exp_rc:
            _fail("PROBE_ATTRIBUTED_CONFIG_MISMATCH", "Leg profile/rand_core metadata mismatch.")

        _check_http(leg.get("http_stats"), len(REQUIRED_SCENARIO_IDS))

        scenarios = leg.get("scenarios")
        if not isinstance(scenarios, dict) or set(scenarios.keys()) != set(REQUIRED_SCENARIO_IDS):
            _fail("MISSING_BROWSER_EXECUTION_EVIDENCE", "Missing or unexpected scenario keys in browser leg.")

        for sc_id in REQUIRED_SCENARIO_IDS:
            sc = scenarios[sc_id]
            if not isinstance(sc, dict) or sc.get("executed") is not True:
                _fail("MISSING_BROWSER_EXECUTION_EVIDENCE", f"Scenario {sc_id} did not execute.")
            if not _matches(sc, nav_ok=True, page_errors=0, console_errors=0):
                _fail("UNEXPECTED_BROWSER_RUNTIME_ERROR", f"Uncaught page/console/navigation error in {sc_id}.")
            if sc.get("status") != "PASS":
                _fail("BROWSER_SCENARIO_FAILED", f"Scenario {sc_id} failed.")

        healthy = scenarios["healthy_rust_and_c"]
        exp_prof_code = 2 if exp_profile == "release" else 1
        exp_rc_code = 1 if exp_rc else 0
        if (
            not _matches(healthy, start_marker=1, profile_code=exp_prof_code, rand_core_code=exp_rc_code, suite_rc=0)
            or not _positive_count(healthy.get("webcrypto_calls"))
        ):
            _fail("PROBE_ATTRIBUTED_CONFIG_MISMATCH", "Healthy scenario build attribution or WebCrypto call count failed.")

        js_direct = scenarios["js_direct_linear_memory"]
        if not _matches(js_direct, step_rc=0, byte_lengths_verified=EXPECTED_BYTE_LENGTHS) or not all(
            type(n) is int for n in js_direct["byte_lengths_verified"]
        ):
            _fail("BROWSER_SCENARIO_FAILED", "Direct JS linear-memory scenario failed.")

        if (
            not _matches(scenarios["webcrypto_undefined"], crypto_undefined=True, start_marker=1, suite_rc=0)
            or not _matches(scenarios["webcrypto_getrandomvalues_missing"], fn_missing=True, suite_rc=0)
            or not _matches(scenarios["webcrypto_throws_exception"], suite_rc=0)
            or not _positive_count(scenarios["webcrypto_throws_exception"].get("thrown_count"))
        ):
            _fail("BROWSER_SCENARIO_FAILED", "WebCrypto unavailability/exception contract verification failed.")

        mid = scenarios["webcrypto_mid_session_degrade_and_recover"]
        if (
            not _matches(mid, init_rc=0, degraded_rc=0, recovered_rc=0)
            or not _positive_count(mid.get("mid_throws"))
        ):
            _fail("BROWSER_SCENARIO_FAILED", "Mid-session WebCrypto degradation/recovery scenario failed.")

        validate_v8_oqs_abort_trap(
            scenarios["oqs_null_abort_trap"],
            require_zeroized_before_abort=False,
            expected_profile=exp_profile,
        )
        validate_v8_oqs_abort_trap(
            scenarios["oqs_entropy_fail_zeroize_and_abort_trap"],
            require_zeroized_before_abort=True,
            expected_profile=exp_profile,
        )

        if not _matches(scenarios["fresh_context_recovery"], suite_rc=0):
            _fail("BROWSER_SCENARIO_FAILED", "Fresh-context recovery scenario failed.")

    cdylib = report.get("standalone_cdylib")
    if not isinstance(cdylib, dict):
        _fail("MISSING_BROWSER_EXECUTION_EVIDENCE", "Missing standalone_cdylib verification block.")
    _check_http(cdylib.get("http_stats"), pages=4, missing=1)
    for key, expected in (
        ("healthy", {"reseed_rc": 0, "fill_zero_rc": 0, "fill_null_rc": -1}),
        ("no_crypto", {"reseed_rc": -5}),
    ):
        sub = cdylib.get(key)
        if (
            not isinstance(sub, dict)
            or not _matches(sub, executed=True, nav_ok=True, page_errors=0, console_errors=0, status="PASS", **expected)
        ):
            _fail("BROWSER_SCENARIO_FAILED", f"Standalone cdylib {key} check failed.")
    validate_v8_oqs_abort_trap(
        cdylib.get("abort_trap"),
        require_zeroized_before_abort=False,
        expected_profile="release",
    )

    neg_load = cdylib.get("negative_missing_wasm_load")
    if (
        not isinstance(neg_load, dict)
        or neg_load.get("nav_ok") is not True
        or neg_load.get("executed") is not True
        or neg_load.get("load_rejected") is not True
        or not _matches(neg_load, http_404_delta=1)
    ):
        _fail("MISSING_LOAD_FAILURE_DETECTION", "Negative missing-Wasm HTTP 404 load probe did not reject as expected.")

    return report


def build_and_bind_wasm_target(
    repo_root: Path,
    *,
    cargo_bin: str,
    wasm_bindgen_bin: Path,
    wasm_bindgen_sha256: str,
    out_dir: Path,
    release: bool,
    rand_core_enabled: bool,
    is_test: bool,
) -> tuple[Path, str]:
    cmd: list[str]
    if is_test:
        cmd = [
            cargo_bin,
            "test",
            "--locked",
            "--no-run",
            "--message-format=json",
            "-p",
            TEST_PACKAGE,
            "--test",
            TEST_TARGET_NAME,
            "--target",
            TARGET_TRIPLE,
        ]
        if release:
            cmd.append("--release")
        if not rand_core_enabled:
            cmd.append("--no-default-features")
        cmd.extend(["--features", "wasm-js"])
        target_name = TEST_TARGET_NAME
    else:
        cmd = [
            cargo_bin,
            "build",
            "--locked",
            "--message-format=json",
            "-p",
            TEST_PACKAGE,
            "--target",
            TARGET_TRIPLE,
            "--release",
            "--features",
            "wasm-js",
        ]
        target_name = "clathrate"

    res = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)
    if res.returncode != 0:
        _fail(
            "BROWSER_WASM_CARGO_BUILD_FAILED",
            f"Cargo build failed ({_summarize_subprocess_failure(returncode=res.returncode, stdout=res.stdout, stderr=res.stderr)}).",
        )
    raw_wasm = parse_cargo_wasm_artifact(res.stdout, target_name=target_name, is_test=is_test)

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    bg_res = run_verified_executable(
        wasm_bindgen_bin,
        wasm_bindgen_sha256,
        ["--target", "web", "--no-typescript", "--out-dir", str(out_dir), str(raw_wasm)],
        cwd=repo_root,
    )
    if bg_res.returncode != 0:
        _fail(
            "WASM_BINDGEN_FAILED",
            f"wasm-bindgen failed ({_summarize_subprocess_failure(returncode=bg_res.returncode, stdout=bg_res.stdout, stderr=bg_res.stderr)}).",
        )

    js_files = sorted(p.name for p in out_dir.glob("*.js") if not p.name.endswith("_bg.js"))
    bg_wasm_files = sorted(p for p in out_dir.glob("*_bg.wasm"))
    if len(js_files) != 1 or len(bg_wasm_files) != 1:
        _fail("WASM_BINDGEN_OUTPUT_INVALID", "Expected 1 ES module .js and 1 _bg.wasm from wasm-bindgen.")

    return (bg_wasm_files[0], js_files[0])


def run_live_browser_wasm_suite(
    repo_root: Path,
    *,
    explicit_wasm_bindgen_bin: Path | None = None,
    explicit_wasm_bindgen_sha256: str | None = None,
    explicit_chromium_bin: Path | None = None,
    explicit_chromium_sha256: str | None = None,
    explicit_node_bin: Path | None = None,
    explicit_node_sha256: str | None = None,
    json_out: Path | None = None,
) -> dict[str, Any]:
    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file():
        _fail("MISSING_LOCKFILE", "Missing root Cargo.lock.")
    lock_before = _sha256_file(lock_path)

    cargo_found = shutil.which("cargo")
    if cargo_found is None:
        _fail("MISSING_CARGO_BINARY", "`cargo` executable not found in PATH.")
    # Preserve `cargo` symlink name for rustup multicall dispatch while requiring an absolute path.
    cargo_bin = os.path.abspath(cargo_found)

    out_path = resolve_confined_json_out(repo_root, str(json_out)) if json_out is not None else None

    wb_bin, wb_sha256, _ = ensure_pinned_wasm_bindgen(
        repo_root,
        explicit_wasm_bindgen_bin,
        expected_explicit_sha256=explicit_wasm_bindgen_sha256,
    )
    wb_ver_res = run_verified_executable(wb_bin, wb_sha256, ["--version"], cwd=repo_root)
    if wb_ver_res.returncode != 0:
        _fail("WASM_BINDGEN_VERSION_FAILED", "`wasm-bindgen --version` exited non-zero.")
    wb_version_line = wb_ver_res.stdout.strip()
    if wb_version_line != PINNED_WASM_BINDGEN_CLI_PREFIX:
        _fail("WASM_BINDGEN_VERSION_MISMATCH", "Unexpected `wasm-bindgen --version` output.")

    node_bin, node_sha256 = resolve_verified_node(
        explicit_node_bin,
        expected_node_sha256=explicit_node_sha256,
    )
    pw_pkg_dir, pw_cli_js, pw_index_js = ensure_pinned_playwright_core(repo_root)
    chromium_bin, chromium_sha256 = ensure_chromium_executable(
        repo_root,
        node_bin=node_bin,
        node_sha256=node_sha256,
        cli_js=pw_cli_js,
        index_js=pw_index_js,
        explicit_chromium_bin=explicit_chromium_bin,
        expected_chromium_sha256=explicit_chromium_sha256,
    )

    staging_root = (repo_root / "target" / "browser-wasm-staging").resolve(strict=False)
    staging_root.mkdir(parents=True, exist_ok=True)

    matrix: list[tuple[bool, bool]] = [
        (False, True),
        (False, False),
        (True, True),
        (True, False),
    ]
    expected_legs: list[tuple[str, bool]] = []
    leg_configs: list[dict[str, Any]] = []
    wasm_sha_by_leg: list[str] = []

    for is_release, rand_core_on in matrix:
        prof = "release" if is_release else "debug"
        rc_tag = "default" if rand_core_on else "no-default"
        leg_dir = staging_root / f"{prof}-{rc_tag}"
        bg_wasm, js_name = build_and_bind_wasm_target(
            repo_root,
            cargo_bin=cargo_bin,
            wasm_bindgen_bin=wb_bin,
            wasm_bindgen_sha256=wb_sha256,
            out_dir=leg_dir,
            release=is_release,
            rand_core_enabled=rand_core_on,
            is_test=True,
        )
        expected_legs.append((prof, rand_core_on))
        wasm_sha_by_leg.append(_sha256_file(bg_wasm))
        leg_configs.append(
            {
                "profile": prof,
                "rand_core_enabled": rand_core_on,
                "bindgen_dir": str(leg_dir),
                "js_filename": js_name,
            }
        )

    cdylib_dir = staging_root / "cdylib-release"
    cdylib_bg_wasm, cdylib_js_name = build_and_bind_wasm_target(
        repo_root,
        cargo_bin=cargo_bin,
        wasm_bindgen_bin=wb_bin,
        wasm_bindgen_sha256=wb_sha256,
        out_dir=cdylib_dir,
        release=True,
        rand_core_enabled=True,
        is_test=False,
    )
    cdylib_wasm_sha = _sha256_file(cdylib_bg_wasm)

    with tempfile.TemporaryDirectory(dir=staging_root) as run_tmp:
        tmp_dir = Path(run_tmp)
        driver_js = tmp_dir / "driver.js"
        driver_cfg = tmp_dir / "config.json"
        driver_js.write_text(NODE_PLAYWRIGHT_HARNESS_JS, encoding="utf-8")
        driver_js_sha = _sha256_file(driver_js)
        driver_cfg.write_text(
            json.dumps(
                {
                    "playwright_package_dir": str(pw_pkg_dir),
                    "chromium_executable_path": str(chromium_bin),
                    "browser_version": CHROMIUM_VERSION,
                    "legs": leg_configs,
                    "cdylib": {
                        "bindgen_dir": str(cdylib_dir),
                        "js_filename": cdylib_js_name,
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        pw_env = dict(os.environ)
        pw_env["PLAYWRIGHT_BROWSERS_PATH"] = str((repo_root / "target" / "playwright-browsers").resolve(strict=False))

        _verify_playwright_tree(pw_pkg_dir)
        harness_res = run_verified_executable(
            node_bin,
            node_sha256,
            [str(driver_js), str(driver_cfg)],
            cwd=repo_root,
            env=pw_env,
            extra_file_pins=(
                (pw_cli_js, PINNED_PLAYWRIGHT_CLI_JS_SHA256),
                (pw_index_js, PINNED_PLAYWRIGHT_INDEX_JS_SHA256),
                (chromium_bin, chromium_sha256),
                (driver_js, driver_js_sha),
            ),
        )

    if harness_res.returncode == 2:
        _fail("CHROMIUM_VERSION_MISMATCH", f"Expected Chromium {CHROMIUM_VERSION}.")
    validated = validate_browser_harness_output(
        returncode=harness_res.returncode,
        stdout=harness_res.stdout,
        stderr=harness_res.stderr,
        expected_legs=expected_legs,
    )

    lock_after = _sha256_file(lock_path)
    if lock_after != lock_before:
        _fail("LOCKFILE_MODIFIED_DURING_CHECK", "Cargo.lock was modified during browser WASM verification.")

    summary: dict[str, Any] = {
        "schema_version": 1,
        "issue": 22,
        "target": TARGET_TRIPLE,
        "feature": "wasm-js",
        "wasm_bindgen_version": wb_version_line,
        "wasm_bindgen_executable_sha256": wb_sha256,
        "playwright_core_version": PINNED_PLAYWRIGHT_CORE_VERSION,
        "playwright_core_tgz_sha256": PINNED_PLAYWRIGHT_CORE_TGZ_SHA256,
        "browser_engine": "chromium",
        "browser_version": validated["browser_version"],
        "chromium_executable_sha256": chromium_sha256,
        "cargo_lock_sha256": lock_after,
        "legs": [
            {
                "profile": leg["profile"],
                "rand_core_enabled": leg["rand_core_enabled"],
                "bg_wasm_sha256": wasm_sha,
                "scenarios_verified": list(REQUIRED_SCENARIO_IDS),
                "webcrypto_calls_healthy": leg["scenarios"]["healthy_rust_and_c"]["webcrypto_calls"],
                "status": "PASS",
            }
            for leg, wasm_sha in zip(validated["legs"], wasm_sha_by_leg, strict=True)
        ],
        "standalone_cdylib": {
            "bg_wasm_sha256": cdylib_wasm_sha,
            "healthy_status": "PASS",
            "no_crypto_status": "PASS",
            "abort_trap_status": "PASS",
            "negative_missing_wasm_load_rejected": True,
        },
        "status": "PASS",
    }

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return summary


def _expect_category(fn: Callable[[], object], expected_category: str) -> None:
    try:
        fn()
    except BrowserWasmRunnerError as exc:
        if exc.category != expected_category:
            raise RuntimeError(
                f"expected BrowserWasmRunnerError({expected_category!r}), got {exc.category!r}: {exc.detail}"
            ) from exc
        return
    raise RuntimeError(f"expected BrowserWasmRunnerError({expected_category!r}), but call succeeded")


def _make_valid_fixture_report() -> dict[str, Any]:
    def _ok_trap(*, zeroized: bool = False) -> dict[str, Any]:
        d: dict[str, Any] = {
            "nav_ok": True,
            "page_errors": 0,
            "console_errors": 0,
            "executed": True,
            "trapped": True,
            "returned_unexpectedly": False,
            "is_wasm_runtime_error": True,
            "exact_runtime_error_name": True,
            "exact_unreachable_message": True,
            "mentions_panic": False,
            "wasm_line_count": 2,
            "wasm_frames": [
                "std[99852f0363dbaf25]::process::abort",
                "clathrate_oqs_randombytes",
            ],
            "status": "PASS",
        }
        if zeroized:
            d["zeroized_before_abort"] = True
        return d

    scenarios = {
        "healthy_rust_and_c": {
            "nav_ok": True,
            "page_errors": 0,
            "console_errors": 0,
            "executed": True,
            "start_marker": 1,
            "profile_code": 2,
            "rand_core_code": 1,
            "suite_rc": 0,
            "webcrypto_calls": 6,
            "status": "PASS",
        },
        "js_direct_linear_memory": {
            "nav_ok": True,
            "page_errors": 0,
            "console_errors": 0,
            "executed": True,
            "step_rc": 0,
            "byte_lengths_verified": [0, 1, 32, 256, 4096],
            "status": "PASS",
        },
        "webcrypto_undefined": {
            "nav_ok": True,
            "page_errors": 0,
            "console_errors": 0,
            "executed": True,
            "crypto_undefined": True,
            "start_marker": 1,
            "suite_rc": 0,
            "status": "PASS",
        },
        "webcrypto_getrandomvalues_missing": {
            "nav_ok": True,
            "page_errors": 0,
            "console_errors": 0,
            "executed": True,
            "fn_missing": True,
            "suite_rc": 0,
            "status": "PASS",
        },
        "webcrypto_throws_exception": {
            "nav_ok": True,
            "page_errors": 0,
            "console_errors": 0,
            "executed": True,
            "suite_rc": 0,
            "thrown_count": 10,
            "status": "PASS",
        },
        "webcrypto_mid_session_degrade_and_recover": {
            "nav_ok": True,
            "page_errors": 0,
            "console_errors": 0,
            "executed": True,
            "init_rc": 0,
            "degraded_rc": 0,
            "recovered_rc": 0,
            "mid_throws": 8,
            "status": "PASS",
        },
        "oqs_null_abort_trap": _ok_trap(zeroized=False),
        "oqs_entropy_fail_zeroize_and_abort_trap": _ok_trap(zeroized=True),
        "fresh_context_recovery": {
            "nav_ok": True,
            "page_errors": 0,
            "console_errors": 0,
            "executed": True,
            "suite_rc": 0,
            "status": "PASS",
        },
    }
    return {
        "schema_version": 1,
        "issue": 22,
        "browser_engine": "chromium",
        "browser_version": "161.0.8219.4",
        "legs": [
            {
                "profile": "release",
                "rand_core_enabled": True,
                "http_stats": {
                    "wasm_200": 9,
                    "js_200": 9,
                    "html_200": 9,
                    "status_404": 0,
                    "other_errors": 0,
                },
                "scenarios": scenarios,
            }
        ],
        "standalone_cdylib": {
            "healthy": {
                "nav_ok": True,
                "page_errors": 0,
                "console_errors": 0,
                "executed": True,
                "reseed_rc": 0,
                "fill_zero_rc": 0,
                "fill_null_rc": -1,
                "status": "PASS",
            },
            "no_crypto": {
                "nav_ok": True,
                "page_errors": 0,
                "console_errors": 0,
                "executed": True,
                "reseed_rc": -5,
                "status": "PASS",
            },
            "abort_trap": {
                "nav_ok": True,
                "page_errors": 0,
                "console_errors": 0,
                "executed": True,
                "trapped": True,
                "returned_unexpectedly": False,
                "is_wasm_runtime_error": True,
                "exact_runtime_error_name": True,
                "exact_unreachable_message": True,
                "mentions_panic": False,
                "wasm_line_count": 1,
                "wasm_frames": ["clathrate_oqs_randombytes"],
                "status": "PASS",
            },
            "negative_missing_wasm_load": {
                "nav_ok": True,
                "executed": True,
                "load_rejected": True,
                "http_404_delta": 1,
            },
            "http_stats": {
                "wasm_200": 3,
                "js_200": 4,
                "html_200": 4,
                "status_404": 1,
                "other_errors": 0,
            },
        },
    }


def run_self_tests(repo_root: Path) -> int:
    expected_one = [("release", True)]
    base_report = _make_valid_fixture_report()
    valid_stdout = HARNESS_MARKER + json.dumps(base_report, separators=(",", ":")) + "\n"
    cases = 0

    # 1. Valid full browser harness output passes (both debug multi-frame and release inlined abort).
    parsed = validate_browser_harness_output(
        returncode=0,
        stdout=valid_stdout,
        stderr="",
        expected_legs=expected_one,
    )
    if parsed["browser_version"] != "161.0.8219.4":
        raise RuntimeError("valid fixture failed browser_version parse")
    cases += 1

    # 2. Non-zero harness exit fails closed with zero echoing of hex, byte arrays, or guest text.
    secret_hex = "cd" * 16
    secret_arr = str(list(range(24)))
    guest_tok = "SYNTHETIC_BROWSER_EXCEPTION_TEXT"
    try:
        validate_browser_harness_output(
            returncode=1,
            stdout=f"leak={secret_hex} {guest_tok}",
            stderr=f"arr={secret_arr}",
            expected_legs=expected_one,
        )
        raise RuntimeError("expected BROWSER_HARNESS_PROCESS_FAILED")
    except BrowserWasmRunnerError as exc:
        if (
            exc.category != "BROWSER_HARNESS_PROCESS_FAILED"
            or secret_hex in str(exc)
            or secret_arr in str(exc)
            or guest_tok in str(exc)
        ):
            raise RuntimeError(f"failure diagnostic leaked guest material: {exc}") from exc
    cases += 1

    # 3. Hex or numeric byte-array leak on exit 0 fails closed without echoing the leaked value.
    for frag in (secret_hex, secret_arr):
        try:
            validate_browser_harness_output(
                returncode=0,
                stdout=valid_stdout + frag + "\n",
                stderr="",
                expected_legs=expected_one,
            )
            raise RuntimeError("expected SECRET_MATERIAL_LEAK_DETECTED")
        except BrowserWasmRunnerError as exc:
            if exc.category != "SECRET_MATERIAL_LEAK_DETECTED" or frag in str(exc):
                raise RuntimeError(f"leak check failed or echoed secret: {exc}") from exc
    cases += 1

    # 4. Missing report line fails closed.
    _expect_category(
        lambda: validate_browser_harness_output(
            returncode=0,
            stdout="ok\n",
            stderr="",
            expected_legs=expected_one,
        ),
        "MISSING_BROWSER_EXECUTION_EVIDENCE",
    )
    cases += 1

    # 5. Skipped or missing scenario fails closed.
    skipped = json.loads(json.dumps(base_report))
    skipped["legs"][0]["scenarios"]["webcrypto_throws_exception"]["executed"] = False
    _expect_category(
        lambda: validate_browser_harness_output(
            returncode=0,
            stdout=HARNESS_MARKER + json.dumps(skipped) + "\n",
            stderr="",
            expected_legs=expected_one,
        ),
        "MISSING_BROWSER_EXECUTION_EVIDENCE",
    )
    cases += 1

    # 6. Uncaught browser pageerror or console.error fails closed.
    page_err = json.loads(json.dumps(base_report))
    page_err["legs"][0]["scenarios"]["healthy_rust_and_c"]["page_errors"] = 1
    _expect_category(
        lambda: validate_browser_harness_output(
            returncode=0,
            stdout=HARNESS_MARKER + json.dumps(page_err) + "\n",
            stderr="",
            expected_legs=expected_one,
        ),
        "UNEXPECTED_BROWSER_RUNTIME_ERROR",
    )
    cases += 1

    # 7. Unexpected HTTP 404 or missing .wasm fetch during normal scenarios fails closed.
    bad_http = json.loads(json.dumps(base_report))
    bad_http["legs"][0]["http_stats"]["status_404"] = 1
    _expect_category(
        lambda: validate_browser_harness_output(
            returncode=0,
            stdout=HARNESS_MARKER + json.dumps(bad_http) + "\n",
            stderr="",
            expected_legs=expected_one,
        ),
        "BROWSER_WASM_LOAD_FAILURE",
    )
    cases += 1

    # 8. Build profile or feature attribution mismatch fails closed.
    _expect_category(
        lambda: validate_browser_harness_output(
            returncode=0,
            stdout=valid_stdout,
            stderr="",
            expected_legs=[("debug", True)],
        ),
        "PROBE_ATTRIBUTED_CONFIG_MISMATCH",
    )
    cases += 1

    # 9. Zero WebCrypto calls in healthy scenario fails closed.
    zero_wc = json.loads(json.dumps(base_report))
    zero_wc["legs"][0]["scenarios"]["healthy_rust_and_c"]["webcrypto_calls"] = 0
    _expect_category(
        lambda: validate_browser_harness_output(
            returncode=0,
            stdout=HARNESS_MARKER + json.dumps(zero_wc) + "\n",
            stderr="",
            expected_legs=expected_one,
        ),
        "PROBE_ATTRIBUTED_CONFIG_MISMATCH",
    )
    cases += 1

    # 10. WebCrypto unavailable/throwing scenario failure fails closed without echoing non-int rc.
    bad_wc = json.loads(json.dumps(base_report))
    bad_wc["legs"][0]["scenarios"]["webcrypto_undefined"]["suite_rc"] = guest_tok
    bad_wc["legs"][0]["scenarios"]["webcrypto_undefined"]["status"] = "FAIL"
    try:
        validate_browser_harness_output(
            returncode=0,
            stdout=HARNESS_MARKER + json.dumps(bad_wc) + "\n",
            stderr="",
            expected_legs=expected_one,
        )
        raise RuntimeError("expected BROWSER_SCENARIO_FAILED")
    except BrowserWasmRunnerError as exc:
        if exc.category != "BROWSER_SCENARIO_FAILED" or guest_tok in str(exc):
            raise RuntimeError(f"scenario failure echoed untrusted suite_rc: {exc}") from exc
    cases += 1

    # 11. Exact V8 abort-trap validation rejects returned callbacks, non-unreachable traps,
    #     Rust panic flags/frames (including generic-space closures), unparsed .wasm lines,
    #     missing debug inner abort frame, spoofed `helper::abort` frames, and non-zeroized buffers.
    base_trap = base_report["legs"][0]["scenarios"]["oqs_entropy_fail_zeroize_and_abort_trap"]
    validate_v8_oqs_abort_trap(
        base_trap,
        require_zeroized_before_abort=True,
        expected_profile="debug",
    )
    for prof, mut_fn in (
        ("release", lambda d: d.update({"trapped": False, "returned_unexpectedly": True})),
        ("release", lambda d: d.update({"exact_unreachable_message": False})),
        ("release", lambda d: d.update({"is_wasm_runtime_error": False})),
        ("release", lambda d: d.update({"mentions_panic": True})),
        ("release", lambda d: d.update({"zeroized_before_abort": False})),
        ("release", lambda d: d.update({"wasm_frames": [], "wasm_line_count": 0})),
        ("release", lambda d: d.update({"wasm_line_count": 3})),
        (
            "release",
            lambda d: d.update(
                {
                    "wasm_frames": [
                        "std[99852f0363dbaf25]::sys::backtrace::__rust_end_short_backtrace::<closure, !>",
                        "clathrate_oqs_randombytes",
                    ],
                    "wasm_line_count": 2,
                }
            ),
        ),
        ("release", lambda d: d.update({"wasm_frames": ["helper::abort_internal_check", "clathrate_oqs_randombytes"], "wasm_line_count": 2})),
        ("release", lambda d: d.update({"wasm_frames": ["helper::abort", "clathrate_oqs_randombytes"], "wasm_line_count": 2})),
        ("release", lambda d: d.update({"wasm_frames": ["clathrate_oqs_randombytes", "unexpected_outer_wrapper"], "wasm_line_count": 2})),
        ("debug", lambda d: d.update({"wasm_frames": ["clathrate_oqs_randombytes"], "wasm_line_count": 1})),
    ):
        cand = json.loads(json.dumps(base_trap))
        mut_fn(cand)
        _expect_category(
            lambda c=cand, p=prof: validate_v8_oqs_abort_trap(
                c,
                require_zeroized_before_abort=True,
                expected_profile=p,
            ),
            "TRAP_PROBE_DID_NOT_TRAP",
        )
    cases += 1

    # 12. Node V8 stack parser (`analyzeV8WasmStack`) preserves frames containing spaces.
    node, node_sha = resolve_verified_node()
    spaced_symbol = "std[9985]::sys::backtrace::__rust_end_short_backtrace::<closure, !>"
    spaced_stack = (
        f"RuntimeError: unreachable\n    at mod.wasm.{spaced_symbol} "
        "(http://127.0.0.1:9999/mod_bg.wasm:wasm-function[12]:0x400)\n"
        "    at mod.wasm.clathrate_oqs_randombytes "
        "(http://127.0.0.1:9999/mod_bg.wasm:wasm-function[34]:0x800)\n"
        "    at mod.wasm.unparsed\n"
    )
    parser_test = V8_STACK_PARSER_JS + "\nconsole.log(JSON.stringify(analyzeV8WasmStack(process.argv[1])));"
    result = run_verified_executable(node, node_sha, ["-e", parser_test, spaced_stack], cwd=repo_root)
    if result.returncode or json.loads(result.stdout) != {
        "wasm_frames": [spaced_symbol, "clathrate_oqs_randombytes"],
        "wasm_line_count": 3,
        "mentions_panic": False,
    }:
        raise RuntimeError("Node V8 stack parser lost a spaced symbol or an unparsed frame")
    cases += 1

    # 12. Negative missing-Wasm HTTP 404 load probe must reject; silent load acceptance fails closed.
    no_404 = json.loads(json.dumps(base_report))
    no_404["standalone_cdylib"]["negative_missing_wasm_load"]["load_rejected"] = False
    _expect_category(
        lambda: validate_browser_harness_output(
            returncode=0,
            stdout=HARNESS_MARKER + json.dumps(no_404) + "\n",
            stderr="",
            expected_legs=expected_one,
        ),
        "MISSING_LOAD_FAILURE_DETECTION",
    )
    cases += 1

    # 13. Browser version string validation rejects arbitrary unredacted strings.
    def check_fixture(data: dict[str, Any]) -> None:
        validate_browser_harness_output(
            returncode=0, stdout=HARNESS_MARKER + json.dumps(data), stderr="", expected_legs=expected_one
        )

    _expect_category(
        lambda: check_fixture(dict(base_report, browser_version="100.0.0.1")), "INVALID_BROWSER_REPORT_SCHEMA"
    )
    for field, value in (("reseed_rc", 0), ("reseed_rc", -5.0)):
        inconsistent = _make_valid_fixture_report()
        inconsistent["standalone_cdylib"]["no_crypto"][field] = value
        _expect_category(lambda: check_fixture(inconsistent), "BROWSER_SCENARIO_FAILED")
    inconsistent = _make_valid_fixture_report()
    del inconsistent["standalone_cdylib"]["http_stats"]
    _expect_category(lambda: check_fixture(inconsistent), "BROWSER_WASM_LOAD_FAILURE")
    for counter in (True, "1", 1.5, guest_tok):
        malformed = _make_valid_fixture_report()
        malformed["legs"][0]["scenarios"]["healthy_rust_and_c"]["webcrypto_calls"] = counter
        try:
            check_fixture(malformed)
        except BrowserWasmRunnerError as exc:
            if exc.category != "PROBE_ATTRIBUTED_CONFIG_MISMATCH" or guest_tok in str(exc):
                raise RuntimeError("Malformed counter was not safely rejected") from exc
        else:
            raise RuntimeError("Malformed counter was accepted")
    bad_ver = json.loads(json.dumps(base_report))
    bad_ver["browser_version"] = f"HeadlessChrome/{guest_tok}"
    try:
        validate_browser_harness_output(
            returncode=0,
            stdout=HARNESS_MARKER + json.dumps(bad_ver) + "\n",
            stderr="",
            expected_legs=expected_one,
        )
        raise RuntimeError("expected INVALID_BROWSER_REPORT_SCHEMA")
    except BrowserWasmRunnerError as exc:
        if exc.category != "INVALID_BROWSER_REPORT_SCHEMA" or guest_tok in str(exc):
            raise RuntimeError(f"browser_version check echoed untrusted text: {exc}") from exc
    cases += 1

    with tempfile.TemporaryDirectory() as tmp:
        from unittest.mock import patch

        tmp_dir = Path(tmp)

        # 14. Explicit --wasm-bindgen-bin requires SHA-256, resolves to canonical absolute path,
        #     and rejects wrong digests.
        fake_wb = tmp_dir / "wasm-bindgen-fake"
        fake_wb.write_bytes(b"#!/bin/sh\necho 'wasm-bindgen 0.2.130'\n")
        if os.name != "nt":
            fake_wb.chmod(0o755)
        wb_sha = _sha256_file(fake_wb)
        saved_wb_env = os.environ.pop("CLATHRATE_WASM_BINDGEN_SHA256", None)
        try:
            _expect_category(
                lambda: ensure_pinned_wasm_bindgen(repo_root, fake_wb, expected_explicit_sha256=None),
                "MISSING_WASM_BINDGEN_SHA256_PIN",
            )
        finally:
            if saved_wb_env is not None:
                os.environ["CLATHRATE_WASM_BINDGEN_SHA256"] = saved_wb_env
        rel_wb = Path(os.path.relpath(fake_wb, Path.cwd()))
        res_wb, got_sha, _ = ensure_pinned_wasm_bindgen(
            repo_root,
            rel_wb,
            expected_explicit_sha256=wb_sha,
        )
        if not res_wb.is_absolute() or res_wb != fake_wb.resolve() or got_sha != wb_sha:
            raise RuntimeError("expected canonical absolute wasm-bindgen path")
        _expect_category(
            lambda: ensure_pinned_wasm_bindgen(repo_root, fake_wb, expected_explicit_sha256="0" * 64),
            "EXECUTABLE_SHA256_MISMATCH",
        )
        cases += 1

        # 15. Explicit --chromium-bin and --node-bin require SHA-256 pins.
        fake_cr = tmp_dir / "chromium-fake"
        fake_cr.write_bytes(b"fake-chromium\n")
        shell_dir = tmp_dir / "target/playwright-browsers" / f"chromium_headless_shell-{EXPECTED_CHROMIUM_HEADLESS_SHELL_REVISION}"
        shell_dir.mkdir(parents=True)
        (shell_dir / ("chrome-headless-shell.exe" if os.name == "nt" else "chrome-headless-shell")).write_bytes(b"wrong")
        with patch.dict(CHROMIUM_SHA256, {_normalize_host_key(platform.system(), platform.machine()): "0" * 64}):
            _expect_category(
                lambda: ensure_chromium_executable(
                    tmp_dir, node_bin=node, node_sha256=node_sha, cli_js=fake_wb, index_js=fake_wb
                ),
                "EXECUTABLE_SHA256_MISMATCH",
            )
        package = tmp_dir / "package"
        (package / "lib").mkdir(parents=True)
        bundle = package / "lib/coreBundle.js"
        bundle.write_bytes(b"original")
        digest = _sha256_bytes(json.dumps({"lib/coreBundle.js": _sha256_file(bundle)}).encode())
        with patch.dict(globals(), PLAYWRIGHT_TREE_SHA256=digest):
            _verify_playwright_tree(package)
            bundle.write_bytes(b"modified")
            _expect_category(lambda: _verify_playwright_tree(package), "PINNED_FILE_SHA256_MISMATCH")
        saved_cr_env = os.environ.pop("CLATHRATE_CHROMIUM_SHA256", None)
        saved_nd_env = os.environ.pop("CLATHRATE_NODE_SHA256", None)
        try:
            _expect_category(
                lambda: resolve_verified_node(fake_cr, expected_node_sha256=None),
                "MISSING_NODE_SHA256_PIN",
            )
            _expect_category(
                lambda: ensure_chromium_executable(
                    repo_root,
                    node_bin=fake_wb,
                    node_sha256=wb_sha,
                    cli_js=fake_wb,
                    index_js=fake_wb,
                    explicit_chromium_bin=fake_cr,
                    expected_chromium_sha256=None,
                ),
                "MISSING_CHROMIUM_SHA256_PIN",
            )
        finally:
            if saved_cr_env is not None:
                os.environ["CLATHRATE_CHROMIUM_SHA256"] = saved_cr_env
            if saved_nd_env is not None:
                os.environ["CLATHRATE_NODE_SHA256"] = saved_nd_env
        cases += 1

        # 16. run_verified_executable always passes canonical absolute argv[0] and re-verifies
        #     both executable and extra_file_pins immediately before spawn.
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("node", 300)) as timed:
            _expect_category(lambda: run_verified_executable(node, node_sha, [], cwd=tmp_dir), "PROCESS_TIMEOUT")
            if timed.call_args.kwargs.get("timeout") != 300:
                raise RuntimeError("Missing browser process deadline")
        pin_sidecar = tmp_dir / "sidecar.js"
        pin_sidecar.write_bytes(b"console.log(1);\n")
        sidecar_sha = _sha256_file(pin_sidecar)
        with patch.object(subprocess, "run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(
                args=[str(fake_wb.resolve())],
                returncode=0,
                stdout="",
                stderr="",
            )
            run_verified_executable(
                rel_wb,
                wb_sha,
                ["--version"],
                cwd=repo_root,
                extra_file_pins=((pin_sidecar, sidecar_sha),),
            )
            argv0 = mock_run.call_args.args[0][0]
            if not os.path.isabs(argv0) or Path(argv0) != fake_wb.resolve():
                raise RuntimeError(f"expected absolute canonical argv[0], got {argv0!r}")

        pin_sidecar.write_bytes(b"tampered\n")
        _expect_category(
            lambda: run_verified_executable(
                rel_wb,
                wb_sha,
                ["--version"],
                cwd=repo_root,
                extra_file_pins=((pin_sidecar, sidecar_sha),),
            ),
            "PINNED_FILE_SHA256_MISMATCH",
        )
        fake_wb.write_bytes(b"tampered-exe\n")
        _expect_category(
            lambda: run_verified_executable(rel_wb, wb_sha, ["--version"], cwd=repo_root),
            "EXECUTABLE_SHA256_MISMATCH",
        )
        cases += 1

        # 17. Tarball traversal (`../escape`) is rejected before extraction.
        bad_tgz = tmp_dir / "bad.tar.gz"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo("../escape")
            payload = b"bad"
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
        bad_tgz.write_bytes(buf.getvalue())
        _expect_category(
            lambda: extract_tar_gz_safely(bad_tgz, tmp_dir / "out"),
            "UNSAFE_ARCHIVE_MEMBER",
        )
        cases += 1

        # 18. Tarball symlink member is rejected before extraction.
        sym_tgz = tmp_dir / "sym.tar.gz"
        buf_sym = io.BytesIO()
        with tarfile.open(fileobj=buf_sym, mode="w:gz") as tf:
            ti = tarfile.TarInfo("pkg/link")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        sym_tgz.write_bytes(buf_sym.getvalue())
        _expect_category(
            lambda: extract_tar_gz_safely(sym_tgz, tmp_dir / "out_sym"),
            "UNSAFE_ARCHIVE_MEMBER",
        )
        cases += 1

        # 19. Cargo JSONL artifact parser validates both test executables and cdylib filenames.
        fake_wasm = tmp_dir / "browser_wasm_runtime-1.wasm"
        fake_wasm.write_bytes(b"\x00asm\x01\x00\x00\x00")
        good_test_jsonl = json.dumps(
            {
                "reason": "compiler-artifact",
                "target": {"name": TEST_TARGET_NAME},
                "profile": {"test": True},
                "executable": str(fake_wasm),
            }
        )
        if parse_cargo_wasm_artifact(good_test_jsonl, target_name=TEST_TARGET_NAME, is_test=True) != fake_wasm.resolve():
            raise RuntimeError("failed to resolve test .wasm artifact")
        _expect_category(
            lambda: parse_cargo_wasm_artifact("", target_name=TEST_TARGET_NAME, is_test=True),
            "MISSING_BROWSER_WASM_ARTIFACT",
        )
        cases += 1

        # 20. Output path confinement allows target/ or temp and rejects tracked repo dirs.
        ok_out = resolve_confined_json_out(repo_root, "target/browser-wasm/summary.json")
        if not ok_out.resolve().parent.is_relative_to((repo_root / "target").resolve()):
            raise RuntimeError("expected target/ path confinement")
        _expect_category(
            lambda: resolve_confined_json_out(repo_root, "docs/rogue.json"),
            "UNSAFE_JSON_OUT_PATH",
        )
        _expect_category(
            lambda: resolve_confined_json_out(repo_root, "target/../README.md"),
            "UNSAFE_JSON_OUT_PATH",
        )
        cases += 1

    return cases


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--run",
        action="store_true",
        help="Build and execute all 4 wasm-js test configurations + standalone cdylib in Headless Chromium.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline deterministic positive/negative verifier regressions.",
    )
    parser.add_argument(
        "--wasm-bindgen-bin",
        type=Path,
        default=None,
        help=f"Optional path to pre-installed wasm-bindgen CLI (defaults to pinned {PINNED_WASM_BINDGEN_VERSION}).",
    )
    parser.add_argument(
        "--wasm-bindgen-sha256",
        type=str,
        default=None,
        help="Required 64-hex SHA-256 digest when --wasm-bindgen-bin is outside target/wasm-bindgen-bin.",
    )
    parser.add_argument(
        "--chromium-bin",
        type=Path,
        default=None,
        help="Optional path to pre-installed Chromium/Chrome executable.",
    )
    parser.add_argument(
        "--chromium-sha256",
        type=str,
        default=None,
        help="Required 64-hex SHA-256 digest when --chromium-bin is supplied.",
    )
    parser.add_argument(
        "--node-bin",
        type=Path,
        default=None,
        help="Optional path to Node.js executable.",
    )
    parser.add_argument(
        "--node-sha256",
        type=str,
        default=None,
        help="Required 64-hex SHA-256 digest when --node-bin is supplied.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional JSON summary output path (must reside under target/ or system temp).",
    )
    args = parser.parse_args(argv)

    if not args.run and not args.self_test:
        parser.error("specify --run and/or --self-test")

    repo_root = Path(__file__).resolve().parent.parent

    if args.self_test:
        n_cases = run_self_tests(repo_root)
        print(
            f"browser_wasm_runner self-test passed: {n_cases} positive/negative WebCrypto, trap, "
            "zero-echo, load-failure, archive & SHA-256 regressions OK"
        )

    if args.run:
        summary = run_live_browser_wasm_suite(
            repo_root,
            explicit_wasm_bindgen_bin=args.wasm_bindgen_bin,
            explicit_wasm_bindgen_sha256=args.wasm_bindgen_sha256,
            explicit_chromium_bin=args.chromium_bin,
            explicit_chromium_sha256=args.chromium_sha256,
            explicit_node_bin=args.node_bin,
            explicit_node_sha256=args.node_sha256,
            json_out=args.json_out,
        )
        print(
            f"Verified Browser WASM runtime ({summary['target']} + {summary['feature']}, "
            f"{summary['wasm_bindgen_version']}, Chromium {summary['browser_version']}, "
            f"legs={len(summary['legs'])}, cdylib=PASS, negative_404=PASS) OK"
        )

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrowserWasmRunnerError as err:
        print(f"error: {err}", file=sys.stderr)
        raise SystemExit(1) from err
