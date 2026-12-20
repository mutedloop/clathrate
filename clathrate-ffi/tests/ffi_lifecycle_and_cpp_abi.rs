// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

#![cfg(any(unix, windows))]

//! Sprint 5 (`S5`) & `#4` FFI Error/Zeroization Matrix, `clathrate.h` Symbol Parity,
//! and C++17 / C++20 `staticlib` + `cdylib` Consumer Qualification (Unix + Windows MSVC).

use std::env;
use std::fs;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use clathrate::{
    CLATHRATE_ERR_ALPHA_TOO_LONG, CLATHRATE_ERR_ENTROPY_HEALTH, CLATHRATE_ERR_INVALID_ARG,
    CLATHRATE_ERR_NULL_PTR, CLATHRATE_FLAG_NONE, CLATHRATE_FLAG_STRICT_HYBRID,
    CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_LOCK_STRICT, CLATHRATE_OK, CLATHRATE_STRENGTH_256,
    CLATHRATE_STRENGTH_512, ClathrateHandle, clathrate_f64_01, clathrate_fill, clathrate_fill_pr,
    clathrate_fill_with_alpha, clathrate_free, clathrate_generate, clathrate_generate_pr,
    clathrate_handle_f64_01, clathrate_handle_reseed, clathrate_handle_u64,
    clathrate_handle_uniform_u64, clathrate_new, clathrate_oqs_randombytes, clathrate_reseed,
    clathrate_rng_f64_01, clathrate_rng_u32, clathrate_rng_u64, clathrate_rng_uniform_u32,
    clathrate_rng_uniform_u64, clathrate_u32, clathrate_u64, clathrate_uniform_u32,
    clathrate_uniform_u64,
};

fn normalize_exe_path(p: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = p.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                return PathBuf::from(stripped);
            }
        }
    }
    p
}

fn resolve_cargo_build_layout() -> (Option<String>, String, PathBuf) {
    let exe = normalize_exe_path(
        env::current_exe()
            .expect("failed to query current test executable path")
            .canonicalize()
            .expect("failed to canonicalize current test executable path"),
    );
    let artifact_dir = exe
        .ancestors()
        .find(|path| path.ends_with("deps") || path.ends_with("build"))
        .and_then(|path| path.parent())
        .unwrap_or_else(|| panic!("missing Cargo profile directory in {}", exe.display()));
    let cargo_profile = match artifact_dir.file_name().and_then(|name| name.to_str()) {
        Some("debug") => "dev",
        Some(profile) => profile,
        None => panic!("invalid Cargo profile in {}", exe.display()),
    };

    let targets = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--print", "target-list"])
        .output()
        .expect("failed to query rustc targets");
    assert!(
        targets.status.success(),
        "rustc target-list failed: {targets:?}"
    );
    let targets = String::from_utf8(targets.stdout).expect("invalid rustc target list");
    let triple = artifact_dir
        .parent()
        .and_then(|dir| dir.file_name())
        .and_then(|name| name.to_str())
        .filter(|name| targets.lines().any(|target| target == *name));
    (
        triple.map(str::to_owned),
        cargo_profile.to_owned(),
        artifact_dir.to_owned(),
    )
}

#[cfg(windows)]
fn query_windows_native_static_libs(
    cargo: &str,
    workspace_dir: &Path,
    cargo_profile: &str,
    target_triple: Option<&str>,
    target_dir: &Path,
) -> Vec<String> {
    let mut cmd = Command::new(cargo);
    cmd.current_dir(workspace_dir)
        .env("CARGO_TERM_COLOR", "never")
        .args([
            "rustc",
            "--color",
            "never",
            "--locked",
            "--profile",
            cargo_profile,
            "-p",
            "clathrate-ffi",
            "--lib",
        ]);
    if let Some(triple) = target_triple {
        cmd.args(["--target", triple]);
    }
    cmd.arg("--target-dir").arg(target_dir);
    if !cfg!(feature = "rand-core") {
        cmd.arg("--no-default-features");
    }
    if cfg!(feature = "wasm-js") {
        cmd.args(["--features", "wasm-js"]);
    }
    cmd.args(["--", "--print=native-static-libs"]);
    let out = cmd
        .output()
        .expect("failed to query rustc native-static-libs");
    assert!(
        out.status.success(),
        "cargo rustc --print=native-static-libs failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    let line = stderr
        .lines()
        .find_map(|ln| ln.split_once("native-static-libs:").map(|(_, rest)| rest))
        .unwrap_or_else(|| panic!("missing native-static-libs note in:\n{stderr}"));
    line.split_whitespace().map(str::to_owned).collect()
}

#[cfg(windows)]
fn resolve_msvc_cl_env(tmp_dir: &Path) -> (PathBuf, Vec<(String, String)>) {
    let find_cl_in_path = |path_val: &std::ffi::OsStr| -> Option<PathBuf> {
        env::split_paths(path_val)
            .map(|dir| dir.join("cl.exe"))
            .find(|candidate| candidate.is_file())
    };

    if let Some(path_os) = env::var_os("PATH") {
        if env::var_os("INCLUDE").is_some() && env::var_os("LIB").is_some() {
            if let Some(cl) = find_cl_in_path(&path_os) {
                return (cl, env::vars().collect());
            }
        }
    }

    let pf86 = env::var_os("ProgramFiles(x86)")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));
    let vswhere = pf86
        .join("Microsoft Visual Studio")
        .join("Installer")
        .join("vswhere.exe");
    assert!(
        vswhere.is_file(),
        "vswhere.exe not found at {} (install Visual Studio Build Tools with C++ workload)",
        vswhere.display()
    );

    let vs_out = Command::new(&vswhere)
        .args([
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ])
        .output()
        .expect("failed to execute vswhere.exe");
    let mut install_path = String::from_utf8_lossy(&vs_out.stdout).trim().to_owned();
    if install_path.is_empty() {
        let fallback = Command::new(&vswhere)
            .args(["-latest", "-products", "*", "-property", "installationPath"])
            .output()
            .expect("failed to execute fallback vswhere.exe");
        install_path = String::from_utf8_lossy(&fallback.stdout).trim().to_owned();
    }
    assert!(
        !install_path.is_empty(),
        "vswhere.exe returned no Visual Studio installation with VC tools"
    );

    let vcvars_name = if cfg!(target_arch = "aarch64") {
        "vcvarsarm64.bat"
    } else if cfg!(target_arch = "x86") {
        "vcvars32.bat"
    } else {
        "vcvars64.bat"
    };
    let vcvars = PathBuf::from(&install_path)
        .join("VC")
        .join("Auxiliary")
        .join("Build")
        .join(vcvars_name);
    assert!(
        vcvars.is_file(),
        "MSVC environment script not found at {}",
        vcvars.display()
    );

    let init_bat = tmp_dir.join("init_msvc_env.bat");
    fs::write(
        &init_bat,
        format!(
            "@echo off\r\ncall \"{}\" >nul\r\nif errorlevel 1 exit /b 1\r\nset\r\n",
            vcvars.display()
        ),
    )
    .expect("write init_msvc_env.bat");

    let env_out = Command::new("cmd.exe")
        .args(["/d", "/c"])
        .arg(&init_bat)
        .output()
        .expect("invoke cmd.exe for vcvars");
    assert!(
        env_out.status.success(),
        "vcvars initialization failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&env_out.stdout),
        String::from_utf8_lossy(&env_out.stderr)
    );

    let mut env_pairs = Vec::new();
    let mut path_value = String::new();
    for line in String::from_utf8_lossy(&env_out.stdout).lines() {
        if let Some((k, v)) = line.split_once('=') {
            if !k.is_empty() {
                if k.eq_ignore_ascii_case("PATH") {
                    path_value = v.to_owned();
                }
                env_pairs.push((k.to_owned(), v.to_owned()));
            }
        }
    }
    let cl_exe = find_cl_in_path(std::ffi::OsStr::new(&path_value))
        .unwrap_or_else(|| panic!("cl.exe not found in initialized vcvars PATH"));
    (cl_exe, env_pairs)
}

#[test]
fn ffi_handle_and_global_error_matrix_and_buffer_zeroization() {
    let alpha_ok = b"s5-ffi-domain";
    let alpha_over = [0xEEu8; 85];

    // 1. `clathrate_new` invalid argument matrix & dirty `out_handle` clearing
    assert_eq!(
        unsafe {
            clathrate_new(
                CLATHRATE_STRENGTH_256,
                CLATHRATE_LOCK_BEST_EFFORT,
                CLATHRATE_FLAG_NONE,
                core::ptr::null_mut(),
            )
        },
        CLATHRATE_ERR_NULL_PTR
    );

    for &(bad_strength, bad_lock, bad_flags) in &[
        (0u32, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE),
        (128, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE),
        (1024, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE),
        (CLATHRATE_STRENGTH_256, 2, CLATHRATE_FLAG_NONE),
        (CLATHRATE_STRENGTH_512, u32::MAX, CLATHRATE_FLAG_NONE),
        (CLATHRATE_STRENGTH_256, CLATHRATE_LOCK_BEST_EFFORT, 1 << 1),
        (CLATHRATE_STRENGTH_512, CLATHRATE_LOCK_STRICT, u32::MAX),
    ] {
        let mut sentinel = core::ptr::dangling_mut::<ClathrateHandle>();
        assert_eq!(
            unsafe { clathrate_new(bad_strength, bad_lock, bad_flags, &mut sentinel) },
            CLATHRATE_ERR_INVALID_ARG
        );
        assert!(
            sentinel.is_null(),
            "failed clathrate_new must overwrite *out_handle with NULL"
        );
    }

    // Keep ABI coverage independent of the host's locked-memory allowance.
    let mut strict = core::ptr::dangling_mut::<ClathrateHandle>();
    match unsafe {
        clathrate_new(
            CLATHRATE_STRENGTH_512,
            CLATHRATE_LOCK_BEST_EFFORT,
            CLATHRATE_FLAG_STRICT_HYBRID,
            &mut strict,
        )
    } {
        CLATHRATE_OK => {
            assert!(!strict.is_null());
            unsafe { clathrate_free(strict) };
        }
        CLATHRATE_ERR_ENTROPY_HEALTH => {
            assert!(strict.is_null());
            eprintln!("strict hybrid rejected live sources; no handle returned");
        }
        status => panic!("unexpected strict hybrid status {status}"),
    }
    let mut h256: *mut ClathrateHandle = core::ptr::null_mut();
    let mut h512: *mut ClathrateHandle = core::ptr::null_mut();
    assert_eq!(
        unsafe {
            clathrate_new(
                CLATHRATE_STRENGTH_256,
                CLATHRATE_LOCK_BEST_EFFORT,
                CLATHRATE_FLAG_NONE,
                &mut h256,
            )
        },
        CLATHRATE_OK
    );
    assert_eq!(
        unsafe {
            clathrate_new(
                CLATHRATE_STRENGTH_512,
                CLATHRATE_LOCK_BEST_EFFORT,
                CLATHRATE_FLAG_NONE,
                &mut h512,
            )
        },
        CLATHRATE_OK
    );
    assert!(!h256.is_null() && !h512.is_null());

    // 3. Dirty-buffer zeroization on NULL/overlong alpha and NULL handles
    let mut dirty = [0xA5u8; 48];

    assert_eq!(
        unsafe { clathrate_fill_with_alpha(dirty.as_mut_ptr(), dirty.len(), core::ptr::null(), 1) },
        CLATHRATE_ERR_NULL_PTR
    );
    assert_eq!(dirty, [0u8; 48]);

    dirty.fill(0xA5);
    assert_eq!(
        unsafe { clathrate_fill_pr(dirty.as_mut_ptr(), dirty.len(), core::ptr::null(), 4) },
        CLATHRATE_ERR_NULL_PTR
    );
    assert_eq!(dirty, [0u8; 48]);

    dirty.fill(0xA5);
    assert_eq!(
        unsafe {
            clathrate_fill_pr(
                dirty.as_mut_ptr(),
                dirty.len(),
                alpha_over.as_ptr(),
                alpha_over.len(),
            )
        },
        CLATHRATE_ERR_ALPHA_TOO_LONG
    );
    assert_eq!(dirty, [0u8; 48]);

    for &h in &[h256, h512] {
        // Empty 0-byte generate with NULL buf and valid alpha
        assert_eq!(
            unsafe {
                clathrate_generate(
                    h,
                    core::ptr::null_mut(),
                    0,
                    alpha_ok.as_ptr(),
                    alpha_ok.len(),
                )
            },
            CLATHRATE_OK
        );
        assert_eq!(
            unsafe { clathrate_generate(h, core::ptr::null_mut(), 16, core::ptr::null(), 0) },
            CLATHRATE_ERR_NULL_PTR
        );

        dirty.fill(0x5A);
        assert_eq!(
            unsafe {
                clathrate_generate(
                    core::ptr::null_mut(),
                    dirty.as_mut_ptr(),
                    dirty.len(),
                    core::ptr::null(),
                    0,
                )
            },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(dirty, [0u8; 48]);

        dirty.fill(0x5A);
        assert_eq!(
            unsafe { clathrate_generate(h, dirty.as_mut_ptr(), dirty.len(), core::ptr::null(), 1) },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(dirty, [0u8; 48]);

        dirty.fill(0x5A);
        assert_eq!(
            unsafe {
                clathrate_generate(
                    h,
                    dirty.as_mut_ptr(),
                    dirty.len(),
                    alpha_over.as_ptr(),
                    alpha_over.len(),
                )
            },
            CLATHRATE_ERR_ALPHA_TOO_LONG
        );
        assert_eq!(dirty, [0u8; 48]);

        dirty.fill(0x5A);
        assert_eq!(
            unsafe {
                clathrate_generate_pr(
                    core::ptr::null_mut(),
                    dirty.as_mut_ptr(),
                    dirty.len(),
                    core::ptr::null(),
                    0,
                )
            },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(dirty, [0u8; 48]);

        dirty.fill(0x5A);
        assert_eq!(
            unsafe {
                clathrate_generate_pr(h, dirty.as_mut_ptr(), dirty.len(), core::ptr::null(), 1)
            },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(dirty, [0u8; 48]);

        dirty.fill(0x5A);
        assert_eq!(
            unsafe {
                clathrate_generate_pr(
                    h,
                    dirty.as_mut_ptr(),
                    dirty.len(),
                    alpha_over.as_ptr(),
                    alpha_over.len(),
                )
            },
            CLATHRATE_ERR_ALPHA_TOO_LONG
        );
        assert_eq!(dirty, [0u8; 48]);

        assert_eq!(
            unsafe { clathrate_handle_reseed(core::ptr::null_mut(), core::ptr::null(), 0) },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(
            unsafe { clathrate_handle_reseed(h, core::ptr::null(), 1) },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(
            unsafe { clathrate_handle_reseed(h, alpha_over.as_ptr(), alpha_over.len()) },
            CLATHRATE_ERR_ALPHA_TOO_LONG
        );
    }

    // 4. Typed helper NULL guards and dirty-scalar zeroization on error
    assert_eq!(
        unsafe { clathrate_u32(core::ptr::null_mut()) },
        CLATHRATE_ERR_NULL_PTR
    );
    assert_eq!(
        unsafe { clathrate_u64(core::ptr::null_mut()) },
        CLATHRATE_ERR_NULL_PTR
    );
    assert_eq!(
        unsafe { clathrate_f64_01(core::ptr::null_mut()) },
        CLATHRATE_ERR_NULL_PTR
    );
    assert_eq!(
        unsafe { clathrate_uniform_u32(5, core::ptr::null_mut()) },
        CLATHRATE_ERR_NULL_PTR
    );
    assert_eq!(
        unsafe { clathrate_uniform_u64(5, core::ptr::null_mut()) },
        CLATHRATE_ERR_NULL_PTR
    );

    let mut u32_slot = 0xDEAD_BEEFu32;
    assert_eq!(
        unsafe { clathrate_uniform_u32(0, &mut u32_slot) },
        CLATHRATE_ERR_INVALID_ARG
    );
    assert_eq!(u32_slot, 0);

    let mut u64_slot = 0xDEAD_BEEF_CAFE_BABEu64;
    assert_eq!(
        unsafe { clathrate_uniform_u64(0, &mut u64_slot) },
        CLATHRATE_ERR_INVALID_ARG
    );
    assert_eq!(u64_slot, 0);

    u64_slot = 0xDEAD_BEEF_CAFE_BABEu64;
    assert_eq!(
        unsafe { clathrate_handle_u64(core::ptr::null_mut(), &mut u64_slot) },
        CLATHRATE_ERR_NULL_PTR
    );
    assert_eq!(u64_slot, 0);
    assert_eq!(
        unsafe { clathrate_handle_u64(h256, core::ptr::null_mut()) },
        CLATHRATE_ERR_NULL_PTR
    );

    u64_slot = 0xDEAD_BEEF_CAFE_BABEu64;
    assert_eq!(
        unsafe { clathrate_handle_uniform_u64(core::ptr::null_mut(), 10, &mut u64_slot) },
        CLATHRATE_ERR_NULL_PTR
    );
    assert_eq!(u64_slot, 0);

    u64_slot = 0xDEAD_BEEF_CAFE_BABEu64;
    assert_eq!(
        unsafe { clathrate_handle_uniform_u64(h256, 0, &mut u64_slot) },
        CLATHRATE_ERR_INVALID_ARG
    );
    assert_eq!(u64_slot, 0);

    let mut f64_slot = 0.75f64;
    assert_eq!(
        unsafe { clathrate_handle_f64_01(core::ptr::null_mut(), &mut f64_slot) },
        CLATHRATE_ERR_NULL_PTR
    );
    assert_eq!(f64_slot.to_bits(), 0u64);
    assert_eq!(
        unsafe { clathrate_handle_f64_01(h256, core::ptr::null_mut()) },
        CLATHRATE_ERR_NULL_PTR
    );

    // Exercise remaining global & direct-return functions
    assert_eq!(
        unsafe { clathrate_fill(dirty.as_mut_ptr(), 32) },
        CLATHRATE_OK
    );
    assert_eq!(clathrate_reseed(), CLATHRATE_OK);
    unsafe { clathrate_oqs_randombytes(dirty.as_mut_ptr(), 32) };
    let _ = clathrate_rng_u32();
    let _ = clathrate_rng_u64();
    assert_eq!(clathrate_rng_uniform_u32(1), 0);
    assert_eq!(clathrate_rng_uniform_u64(1), 0);
    assert!((0.0..1.0).contains(&clathrate_rng_f64_01()));

    unsafe {
        clathrate_free(h256);
        clathrate_free(h512);
    }
}

fn cdylib_filename() -> &'static str {
    if cfg!(windows) {
        "clathrate.dll"
    } else if cfg!(target_os = "macos") {
        "libclathrate.dylib"
    } else {
        "libclathrate.so"
    }
}

#[test]
fn cpp17_and_cpp20_consumers_staticlib_asan_ubsan_and_cdylib_fork_and_threads() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    let workspace_dir = manifest_dir
        .parent()
        .expect("workspace root parent of clathrate-ffi");
    let include_dir = manifest_dir.join("include");

    // Check the 23 public ABI names and 16 constants.
    let header_text =
        fs::read_to_string(include_dir.join("clathrate.h")).expect("read clathrate.h");
    for required_token in [
        "CLATHRATE_OK",
        "CLATHRATE_ERR_NULL_PTR",
        "CLATHRATE_ERR_INVALID_ARG",
        "CLATHRATE_ERR_ALPHA_TOO_LONG",
        "CLATHRATE_ERR_PAGE_ALLOC",
        "CLATHRATE_ERR_ENTROPY_HEALTH",
        "CLATHRATE_ERR_DRBG_STATE",
        "CLATHRATE_ERR_POISONED",
        "CLATHRATE_ERR_PANIC",
        "CLATHRATE_MAX_ALPHA_BYTES",
        "CLATHRATE_STRENGTH_256",
        "CLATHRATE_STRENGTH_512",
        "CLATHRATE_LOCK_BEST_EFFORT",
        "CLATHRATE_LOCK_STRICT",
        "CLATHRATE_FLAG_NONE",
        "CLATHRATE_FLAG_STRICT_HYBRID",
        "clathrate_fill",
        "clathrate_fill_with_alpha",
        "clathrate_fill_pr",
        "clathrate_reseed",
        "clathrate_new",
        "clathrate_generate",
        "clathrate_generate_pr",
        "clathrate_handle_reseed",
        "clathrate_free",
        "clathrate_oqs_randombytes",
        "clathrate_u32",
        "clathrate_u64",
        "clathrate_uniform_u32",
        "clathrate_uniform_u64",
        "clathrate_f64_01",
        "clathrate_handle_u64",
        "clathrate_handle_uniform_u64",
        "clathrate_handle_f64_01",
        "clathrate_rng_u32",
        "clathrate_rng_u64",
        "clathrate_rng_uniform_u32",
        "clathrate_rng_uniform_u64",
        "clathrate_rng_f64_01",
    ] {
        assert!(
            header_text.contains(required_token),
            "clathrate.h missing expected ABI token `{required_token}`"
        );
    }

    let (target_triple, cargo_profile, artifact_dir) = resolve_cargo_build_layout();
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut build_cmd = Command::new(&cargo);
    build_cmd.current_dir(workspace_dir).args([
        "build",
        "--locked",
        "--profile",
        &cargo_profile,
        "-p",
        "clathrate-ffi",
    ]);
    let mut target_dir = artifact_dir
        .parent()
        .expect("missing Cargo target directory");
    if let Some(ref triple) = target_triple {
        build_cmd.args(["--target", triple]);
        target_dir = target_dir.parent().expect("missing target triple parent");
    }
    build_cmd.arg("--target-dir").arg(target_dir);
    if !cfg!(feature = "rand-core") {
        build_cmd.arg("--no-default-features");
    }
    if cfg!(feature = "wasm-js") {
        build_cmd.args(["--features", "wasm-js"]);
    }
    assert!(
        build_cmd.status().expect("invoke cargo build").success(),
        "cargo build -p clathrate-ffi failed"
    );

    let staticlib = if cfg!(windows) {
        artifact_dir.join("clathrate.lib")
    } else {
        artifact_dir.join("libclathrate.a")
    };
    let cdylib = artifact_dir.join(cdylib_filename());
    assert!(staticlib.exists(), "missing {}", staticlib.display());
    assert!(cdylib.exists(), "missing {}", cdylib.display());
    #[cfg(windows)]
    let cdylib_import_lib = {
        let imp = artifact_dir.join("clathrate.dll.lib");
        assert!(imp.exists(), "missing {}", imp.display());
        imp
    };

    let tmp_dir = artifact_dir.join(format!("clathrate_cpp_abi_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("create fresh C++ test directory");

    let cpp_src = tmp_dir.join("consumer.cpp");
    let cpp_code = r#"
#include "clathrate.h"

#include <array>
#include <cassert>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <thread>
#include <type_traits>
#include <vector>
#ifdef _WIN32
#include <crtdbg.h>
#include <cstdlib>
#else
#include <sys/wait.h>
#include <unistd.h>
#endif

#ifdef NDEBUG
#error "S5 requires active consumer assertions"
#endif

/* Compile-time checks of 16 constants and 23 C declarations. */
static_assert(CLATHRATE_OK == 0, "CLATHRATE_OK");
static_assert(CLATHRATE_ERR_NULL_PTR == -1, "CLATHRATE_ERR_NULL_PTR");
static_assert(CLATHRATE_ERR_INVALID_ARG == -2, "CLATHRATE_ERR_INVALID_ARG");
static_assert(CLATHRATE_ERR_ALPHA_TOO_LONG == -3, "CLATHRATE_ERR_ALPHA_TOO_LONG");
static_assert(CLATHRATE_ERR_PAGE_ALLOC == -4, "CLATHRATE_ERR_PAGE_ALLOC");
static_assert(CLATHRATE_ERR_ENTROPY_HEALTH == -5, "CLATHRATE_ERR_ENTROPY_HEALTH");
static_assert(CLATHRATE_ERR_DRBG_STATE == -6, "CLATHRATE_ERR_DRBG_STATE");
static_assert(CLATHRATE_ERR_POISONED == -7, "CLATHRATE_ERR_POISONED");
static_assert(CLATHRATE_ERR_PANIC == -8, "CLATHRATE_ERR_PANIC");
static_assert(CLATHRATE_MAX_ALPHA_BYTES == 84u, "CLATHRATE_MAX_ALPHA_BYTES");
static_assert(CLATHRATE_STRENGTH_256 == 256u, "CLATHRATE_STRENGTH_256");
static_assert(CLATHRATE_STRENGTH_512 == 512u, "CLATHRATE_STRENGTH_512");
static_assert(CLATHRATE_LOCK_BEST_EFFORT == 0u, "CLATHRATE_LOCK_BEST_EFFORT");
static_assert(CLATHRATE_LOCK_STRICT == 1u, "CLATHRATE_LOCK_STRICT");
static_assert(CLATHRATE_FLAG_NONE == 0u, "CLATHRATE_FLAG_NONE");
static_assert(CLATHRATE_FLAG_STRICT_HYBRID == 1u, "CLATHRATE_FLAG_STRICT_HYBRID");

static_assert(std::is_same<decltype(&clathrate_fill), int32_t(*)(uint8_t*, size_t)>::value, "fill sig");
static_assert(std::is_same<decltype(&clathrate_fill_with_alpha), int32_t(*)(uint8_t*, size_t, const uint8_t*, size_t)>::value, "fill_alpha sig");
static_assert(std::is_same<decltype(&clathrate_fill_pr), int32_t(*)(uint8_t*, size_t, const uint8_t*, size_t)>::value, "fill_pr sig");
static_assert(std::is_same<decltype(&clathrate_reseed), int32_t(*)()>::value, "reseed sig");
static_assert(std::is_same<decltype(&clathrate_new), int32_t(*)(uint32_t, uint32_t, uint32_t, ClathrateHandle**)>::value, "new sig");
static_assert(std::is_same<decltype(&clathrate_generate), int32_t(*)(ClathrateHandle*, uint8_t*, size_t, const uint8_t*, size_t)>::value, "gen sig");
static_assert(std::is_same<decltype(&clathrate_generate_pr), int32_t(*)(ClathrateHandle*, uint8_t*, size_t, const uint8_t*, size_t)>::value, "gen_pr sig");
static_assert(std::is_same<decltype(&clathrate_handle_reseed), int32_t(*)(ClathrateHandle*, const uint8_t*, size_t)>::value, "h_reseed sig");
static_assert(std::is_same<decltype(&clathrate_free), void(*)(ClathrateHandle*)>::value, "free sig");
static_assert(std::is_same<decltype(&clathrate_oqs_randombytes), void(*)(uint8_t*, size_t)>::value, "oqs sig");
static_assert(std::is_same<decltype(&clathrate_u32), int32_t(*)(uint32_t*)>::value, "u32 sig");
static_assert(std::is_same<decltype(&clathrate_u64), int32_t(*)(uint64_t*)>::value, "u64 sig");
static_assert(std::is_same<decltype(&clathrate_uniform_u32), int32_t(*)(uint32_t, uint32_t*)>::value, "unif32 sig");
static_assert(std::is_same<decltype(&clathrate_uniform_u64), int32_t(*)(uint64_t, uint64_t*)>::value, "unif64 sig");
static_assert(std::is_same<decltype(&clathrate_f64_01), int32_t(*)(double*)>::value, "f64 sig");
static_assert(std::is_same<decltype(&clathrate_handle_u64), int32_t(*)(ClathrateHandle*, uint64_t*)>::value, "hu64 sig");
static_assert(std::is_same<decltype(&clathrate_handle_uniform_u64), int32_t(*)(ClathrateHandle*, uint64_t, uint64_t*)>::value, "hunif64 sig");
static_assert(std::is_same<decltype(&clathrate_handle_f64_01), int32_t(*)(ClathrateHandle*, double*)>::value, "hf64 sig");
static_assert(std::is_same<decltype(&clathrate_rng_u32), uint32_t(*)()>::value, "rng32 sig");
static_assert(std::is_same<decltype(&clathrate_rng_u64), uint64_t(*)()>::value, "rng64 sig");
static_assert(std::is_same<decltype(&clathrate_rng_uniform_u32), uint32_t(*)(uint32_t)>::value, "rng_unif32 sig");
static_assert(std::is_same<decltype(&clathrate_rng_uniform_u64), uint64_t(*)(uint64_t)>::value, "rng_unif64 sig");
static_assert(std::is_same<decltype(&clathrate_rng_f64_01), double(*)()>::value, "rng_f64 sig");

using HandlePtr = std::unique_ptr<ClathrateHandle, decltype(&clathrate_free)>;

static bool non_zero(const uint8_t* p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc != 0;
}

int main(int argc, char** argv) {
#ifdef _WIN32
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
#endif
    if (argc > 1 && std::strcmp(argv[1], "--abort-null") == 0) {
        clathrate_oqs_randombytes(nullptr, 1);
        std::printf("UNREACHABLE_AFTER_ABORT\n");
        return 0;
    }
    if (argc > 1 && std::strcmp(argv[1], "--print-sample") == 0) {
        const uint8_t sample_alpha[] = "cpp-proc-sample-alpha";
        ClathrateHandle* raw_h = nullptr;
        assert(clathrate_new(CLATHRATE_STRENGTH_256, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE, &raw_h) == CLATHRATE_OK);
        HandlePtr h256(raw_h, &clathrate_free);
        std::array<uint8_t, 64> sample{};
        assert(clathrate_generate(h256.get(), sample.data(), 32, sample_alpha, sizeof(sample_alpha) - 1) == CLATHRATE_OK);
        assert(clathrate_fill_with_alpha(sample.data() + 32, 32, sample_alpha, sizeof(sample_alpha) - 1) == CLATHRATE_OK);
        assert(non_zero(sample.data(), 32) && non_zero(sample.data() + 32, 32));
        for (size_t i = 0; i < sample.size(); ++i) {
            std::printf("%02x", static_cast<unsigned>(sample[i]));
        }
        std::printf("\n");
        return 0;
    }

    const uint8_t fixed_alpha[] = "cpp-fork-and-raii-alpha";
    uint32_t u32 = 0;
    uint64_t u64 = 0;
    double fraction = 0;
    assert(clathrate_fill(nullptr, 0) == CLATHRATE_OK);
    assert(clathrate_fill_pr(nullptr, 0, nullptr, 0) == CLATHRATE_OK);
    assert(clathrate_reseed() == CLATHRATE_OK);
    assert(clathrate_u32(&u32) == CLATHRATE_OK);
    assert(clathrate_u64(&u64) == CLATHRATE_OK);
    assert(clathrate_uniform_u32(7, &u32) == CLATHRATE_OK && u32 < 7);
    assert(clathrate_uniform_u64(9, &u64) == CLATHRATE_OK && u64 < 9);
    assert(clathrate_f64_01(&fraction) == CLATHRATE_OK && fraction >= 0 && fraction < 1);
    (void)clathrate_rng_u32();
    (void)clathrate_rng_u64();
    assert(clathrate_rng_uniform_u32(7) < 7);

#ifndef _WIN32
    /* 1. Single-threaded fork() divergence check BEFORE spawning C++ worker threads */
    {
        ClathrateHandle* raw_h = nullptr;
        assert(clathrate_new(CLATHRATE_STRENGTH_256, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE, &raw_h) == CLATHRATE_OK);
        HandlePtr h256(raw_h, &clathrate_free);

        std::array<uint8_t, 32> warmup{};
        assert(clathrate_fill_with_alpha(warmup.data(), warmup.size(), fixed_alpha, sizeof(fixed_alpha) - 1) == CLATHRATE_OK);

        int fds[2] = {-1, -1};
        assert(::pipe(fds) == 0);
        pid_t pid = ::fork();
        assert(pid >= 0);
        if (pid == 0) {
            ::close(fds[0]);
            std::array<uint8_t, 64> child_out{};
            bool ok1 = clathrate_generate(h256.get(), child_out.data(), 32, fixed_alpha, sizeof(fixed_alpha) - 1) == CLATHRATE_OK;
            bool ok2 = clathrate_fill_with_alpha(child_out.data() + 32, 32, fixed_alpha, sizeof(fixed_alpha) - 1) == CLATHRATE_OK;
            if (!ok1 || !ok2) _exit(3);
            ssize_t w = ::write(fds[1], child_out.data(), child_out.size());
            ::close(fds[1]);
            _exit(w == 64 ? 0 : 4);
        }
        ::close(fds[1]);
        std::array<uint8_t, 64> parent_out{};
        assert(clathrate_generate(h256.get(), parent_out.data(), 32, fixed_alpha, sizeof(fixed_alpha) - 1) == CLATHRATE_OK);
        assert(clathrate_fill_with_alpha(parent_out.data() + 32, 32, fixed_alpha, sizeof(fixed_alpha) - 1) == CLATHRATE_OK);

        std::array<uint8_t, 64> child_out{};
        size_t got = 0;
        while (got < child_out.size()) {
            ssize_t r = ::read(fds[0], child_out.data() + got, child_out.size() - got);
            assert(r > 0);
            got += static_cast<size_t>(r);
        }
        ::close(fds[0]);
        int st = 0;
        assert(::waitpid(pid, &st, 0) == pid);
        assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
        assert(std::memcmp(parent_out.data(), child_out.data(), 32) != 0);
        assert(std::memcmp(parent_out.data() + 32, child_out.data() + 32, 32) != 0);
    }
#endif

    /* 2. RAII XDRBG-512 handle + dirty buffer wiping on overlong alpha */
    {
        ClathrateHandle* raw512 = nullptr;
        assert(clathrate_new(CLATHRATE_STRENGTH_512, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE, &raw512) == CLATHRATE_OK);
        HandlePtr h512(raw512, &clathrate_free);
        assert(clathrate_handle_reseed(h512.get(), nullptr, 0) == CLATHRATE_OK);
        assert(clathrate_handle_u64(h512.get(), &u64) == CLATHRATE_OK);
        assert(clathrate_handle_uniform_u64(h512.get(), 9, &u64) == CLATHRATE_OK && u64 < 9);
        assert(clathrate_handle_f64_01(h512.get(), &fraction) == CLATHRATE_OK && fraction >= 0 && fraction < 1);

        std::array<uint8_t, 360> out{};
        assert(clathrate_generate_pr(h512.get(), out.data(), out.size(), fixed_alpha, sizeof(fixed_alpha) - 1) == CLATHRATE_OK);
        assert(non_zero(out.data(), out.size()));

        std::array<uint8_t, 85> bad_alpha{};
        bad_alpha.fill(0x41);
        assert(clathrate_generate(h512.get(), out.data(), 64, bad_alpha.data(), bad_alpha.size()) == CLATHRATE_ERR_ALPHA_TOO_LONG);
        assert(!non_zero(out.data(), 64));
    }

    /* 3. Multi-threaded C++ consumer stress across global sharded pool */
    {
        constexpr size_t kThreads = 8;
        std::vector<std::array<uint8_t, 32>> thread_outputs(kThreads);
        std::vector<std::thread> workers;
        for (size_t t = 0; t < kThreads; ++t) {
            workers.emplace_back([&, t]() {
                uint8_t tag = static_cast<uint8_t>(t);
                assert(clathrate_fill_with_alpha(thread_outputs[t].data(), 32, &tag, 1) == CLATHRATE_OK);
                assert(non_zero(thread_outputs[t].data(), 32));
                assert(clathrate_rng_uniform_u64(1000) < 1000);
                double d = clathrate_rng_f64_01();
                assert(d >= 0.0 && d < 1.0);
            });
        }
        for (auto& th : workers) th.join();
        for (size_t i = 0; i < kThreads; ++i) {
            for (size_t j = i + 1; j < kThreads; ++j) {
                assert(thread_outputs[i] != thread_outputs[j]);
            }
        }
    }

    std::printf("SIGABRT=%d\n", SIGABRT);
    return 0;
}
"#;
    fs::write(&cpp_src, cpp_code).unwrap();

    #[cfg(unix)]
    {
        let cxx = env::var("CXX").unwrap_or_else(|_| "c++".to_string());

        for std_flag in ["-std=c++17", "-std=c++20"] {
            // A sanitizer build must not silently fall back to an ordinary consumer.
            let static_bin = tmp_dir.join(format!("cpp_static_{}", &std_flag[5..]));
            let mut cmd_static = Command::new(&cxx);
            cmd_static.args([std_flag, "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-I"]);
            cmd_static.arg(&include_dir);
            cmd_static.args([
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                "-fno-omit-frame-pointer",
            ]);
            cmd_static
                .arg(&cpp_src)
                .arg(&staticlib)
                .args(["-lpthread", "-ldl", "-lm", "-o"])
                .arg(&static_bin);
            let out_compile = cmd_static.output().expect("invoke C++ compiler (static)");
            assert!(
                out_compile.status.success(),
                "C++ {std_flag} staticlib compile failed:\n{}",
                String::from_utf8_lossy(&out_compile.stderr)
            );

            let out_run = Command::new(&static_bin)
                .env("ASAN_OPTIONS", "detect_leaks=0")
                .output()
                .expect("run C++ staticlib binary");
            assert!(
                out_run.status.success(),
                "C++ {std_flag} staticlib binary failed: {:?}\nstderr: {}",
                out_run.status,
                String::from_utf8_lossy(&out_run.stderr)
            );
            let expected_sigabrt: i32 = String::from_utf8_lossy(&out_run.stdout)
                .lines()
                .find_map(|ln| ln.strip_prefix("SIGABRT="))
                .expect("missing SIGABRT line")
                .trim()
                .parse()
                .unwrap();

            // B. Link against `libclathrate.dylib` / `libclathrate.so` (`cdylib`)
            let cdylib_bin = tmp_dir.join(format!("cpp_cdylib_{}", &std_flag[5..]));
            let mut cmd_dyn = Command::new(&cxx);
            cmd_dyn
                .args([std_flag, "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-I"])
                .arg(&include_dir)
                .arg(&cpp_src)
                .arg(&cdylib)
                .args(["-Xlinker", "-rpath", "-Xlinker"])
                .arg(&artifact_dir)
                .args(["-lpthread", "-ldl", "-lm", "-o"])
                .arg(&cdylib_bin);
            let dyn_compile = cmd_dyn.output().expect("invoke C++ compiler (cdylib)");
            assert!(
                dyn_compile.status.success(),
                "C++ {std_flag} cdylib compile failed:\n{}",
                String::from_utf8_lossy(&dyn_compile.stderr)
            );

            let dyn_run = Command::new(&cdylib_bin)
                .output()
                .expect("run C++ cdylib binary");
            assert!(
                dyn_run.status.success(),
                "C++ {std_flag} cdylib binary failed: {:?}\nstderr: {}",
                dyn_run.status,
                String::from_utf8_lossy(&dyn_run.stderr)
            );

            // Verify fail-closed SIGABRT on `clathrate_oqs_randombytes(nullptr, 1)` via cdylib too
            let abort_out = Command::new(&cdylib_bin)
                .arg("--abort-null")
                .output()
                .expect("run C++ cdylib --abort-null");
            assert!(
                !String::from_utf8_lossy(&abort_out.stdout).contains("UNREACHABLE_AFTER_ABORT")
            );
            assert_eq!(abort_out.status.code(), None);
            assert_eq!(abort_out.status.signal(), Some(expected_sigabrt));
        }
    }

    #[cfg(windows)]
    {
        let win_native_libs = query_windows_native_static_libs(
            &cargo,
            workspace_dir,
            &cargo_profile,
            target_triple.as_deref(),
            target_dir,
        );
        let (cl_exe, msvc_env) = resolve_msvc_cl_env(&tmp_dir);

        let dll_search_path = {
            let mut paths = vec![artifact_dir.clone()];
            if let Some(existing) = env::var_os("PATH") {
                paths.extend(env::split_paths(&existing));
            }
            env::join_paths(paths).expect("join DLL search PATH")
        };

        for (tag, std_flag) in [("cpp17", "/std:c++17"), ("cpp20", "/std:c++20")] {
            // A. Link against `clathrate.lib` (`staticlib`)
            let static_obj = format!(
                "/Fo:{}",
                tmp_dir.join(format!("static_{tag}.obj")).display()
            );
            let static_bin = tmp_dir.join(format!("cpp_static_{tag}.exe"));
            let static_exe_arg = format!("/Fe:{}", static_bin.display());
            let out_compile = Command::new(&cl_exe)
                .env_clear()
                .envs(msvc_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                .args([
                    "/nologo",
                    std_flag,
                    "/EHsc",
                    "/TP",
                    "/W4",
                    "/WX",
                    "/MD",
                    "/UNDEBUG",
                    "/D_CRT_SECURE_NO_WARNINGS",
                    "/I",
                ])
                .arg(&include_dir)
                .arg(&static_obj)
                .arg(&static_exe_arg)
                .arg(&cpp_src)
                .arg("/link")
                .arg(&staticlib)
                .args(&win_native_libs)
                .output()
                .expect("invoke MSVC cl.exe (staticlib C++)");
            assert!(
                out_compile.status.success(),
                "MSVC {std_flag} staticlib compile failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out_compile.stdout),
                String::from_utf8_lossy(&out_compile.stderr)
            );

            let out_run = Command::new(&static_bin)
                .output()
                .expect("run MSVC C++ staticlib binary");
            assert!(
                out_run.status.success(),
                "MSVC {std_flag} staticlib binary failed: {:?}\nstderr: {}",
                out_run.status,
                String::from_utf8_lossy(&out_run.stderr)
            );

            // Verify multi-process output divergence across fresh Windows processes
            let sample_a = Command::new(&static_bin)
                .arg("--print-sample")
                .output()
                .expect("run static_bin --print-sample #1");
            let sample_b = Command::new(&static_bin)
                .arg("--print-sample")
                .output()
                .expect("run static_bin --print-sample #2");
            assert!(sample_a.status.success() && sample_b.status.success());
            let hex_a = String::from_utf8_lossy(&sample_a.stdout).trim().to_owned();
            let hex_b = String::from_utf8_lossy(&sample_b.stdout).trim().to_owned();
            assert_eq!(hex_a.len(), 128);
            assert_eq!(hex_b.len(), 128);
            assert_ne!(
                &hex_a[..64],
                &hex_b[..64],
                "handle streams must diverge across processes"
            );
            assert_ne!(
                &hex_a[64..],
                &hex_b[64..],
                "global streams must diverge across processes"
            );

            // B. Link against `clathrate.dll.lib` + `clathrate.dll` (`cdylib`)
            let dyn_obj = format!(
                "/Fo:{}",
                tmp_dir.join(format!("cdylib_{tag}.obj")).display()
            );
            let cdylib_bin = tmp_dir.join(format!("cpp_cdylib_{tag}.exe"));
            let dyn_exe_arg = format!("/Fe:{}", cdylib_bin.display());
            let dyn_compile = Command::new(&cl_exe)
                .env_clear()
                .envs(msvc_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                .args([
                    "/nologo",
                    std_flag,
                    "/EHsc",
                    "/TP",
                    "/W4",
                    "/WX",
                    "/MD",
                    "/UNDEBUG",
                    "/D_CRT_SECURE_NO_WARNINGS",
                    "/I",
                ])
                .arg(&include_dir)
                .arg(&dyn_obj)
                .arg(&dyn_exe_arg)
                .arg(&cpp_src)
                .arg("/link")
                .arg(&cdylib_import_lib)
                .output()
                .expect("invoke MSVC cl.exe (cdylib C++)");
            assert!(
                dyn_compile.status.success(),
                "MSVC {std_flag} cdylib compile failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&dyn_compile.stdout),
                String::from_utf8_lossy(&dyn_compile.stderr)
            );

            let dyn_run = Command::new(&cdylib_bin)
                .env("PATH", &dll_search_path)
                .output()
                .expect("run MSVC C++ cdylib binary");
            assert!(
                dyn_run.status.success(),
                "MSVC {std_flag} cdylib binary failed: {:?}\nstderr: {}",
                dyn_run.status,
                String::from_utf8_lossy(&dyn_run.stderr)
            );

            // Verify fail-closed termination on `clathrate_oqs_randombytes(nullptr, 1)` via DLL
            let abort_out = Command::new(&cdylib_bin)
                .env("PATH", &dll_search_path)
                .arg("--abort-null")
                .output()
                .expect("run MSVC C++ cdylib --abort-null");
            assert!(
                !String::from_utf8_lossy(&abort_out.stdout).contains("UNREACHABLE_AFTER_ABORT"),
                "clathrate_oqs_randombytes(nullptr, 1) returned instead of aborting"
            );
            assert!(
                !abort_out.status.success() && abort_out.status.code() != Some(0),
                "clathrate_oqs_randombytes(nullptr, 1) must fail closed on Windows, got {:?}",
                abort_out.status
            );
        }
    }

    let _ = fs::remove_dir_all(&tmp_dir);
}
