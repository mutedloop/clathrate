// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

#![cfg(any(unix, windows))]

use std::env;
use std::fs;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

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
    // Cargo does not export a CLI --target-dir to the test process. Work outwards
    // from the binary so arbitrary parent directories cannot shift the profile.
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
fn c_consumer_compiles_links_and_runs_against_staticlib_and_header() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    let workspace_dir = manifest_dir
        .parent()
        .expect("workspace root parent of clathrate-ffi");
    let include_dir = manifest_dir.join("include");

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
    let build_status = build_cmd.status().unwrap_or_else(|e| {
        panic!(
            "failed to invoke `{cargo}` in {}: {e}",
            workspace_dir.display()
        )
    });
    assert!(
        build_status.success(),
        "cargo build --profile {cargo_profile} -p clathrate-ffi failed"
    );

    let staticlib = if cfg!(windows) {
        artifact_dir.join("clathrate.lib")
    } else {
        artifact_dir.join("libclathrate.a")
    };
    assert!(
        staticlib.exists(),
        "expected staticlib at {}",
        staticlib.display()
    );

    let tmp_dir = env::temp_dir().join(format!("clathrate_c_smoke_{}", std::process::id()));
    fs::create_dir_all(&tmp_dir).unwrap();
    let c_src = tmp_dir.join("smoke.c");
    let c_bin = if cfg!(windows) {
        tmp_dir.join("smoke_bin.exe")
    } else {
        tmp_dir.join("smoke_bin")
    };

    let c_program = r#"
#include "clathrate.h"
#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <crtdbg.h>
#include <stdlib.h>
static void disable_win_crt_dialogs(void) {
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
}
#endif

#ifdef NDEBUG
#error "ABI checks require active assertions"
#endif

typedef void (*oqs_rand_cb_t)(uint8_t *, size_t);

static int is_all_zero(const uint8_t *buf, size_t len) {
    size_t i;
    uint8_t acc = 0;
    for (i = 0; i < len; ++i) {
        acc |= buf[i];
    }
    return acc == 0;
}

int main(void) {
    uint8_t buf1[64] = {0};
    uint8_t buf2[64] = {0};
    uint8_t oqs_buf[96] = {0};
    const uint8_t alpha[] = "c11-abi-smoke-domain";
    ClathrateHandle *h512 = NULL;
    oqs_rand_cb_t oqs_cb = clathrate_oqs_randombytes;

#ifdef _WIN32
    disable_win_crt_dialogs();
#endif

    /* Global sharded pool */
    assert(clathrate_fill(NULL, 0) == CLATHRATE_OK);
    assert(clathrate_fill(NULL, 16) == CLATHRATE_ERR_NULL_PTR);
    assert(clathrate_fill(buf1, sizeof(buf1)) == CLATHRATE_OK);
    assert(!is_all_zero(buf1, sizeof(buf1)));

    assert(clathrate_fill_pr(buf2, sizeof(buf2), alpha, sizeof(alpha) - 1) == CLATHRATE_OK);
    assert(!is_all_zero(buf2, sizeof(buf2)));
    assert(memcmp(buf1, buf2, sizeof(buf1)) != 0);
    assert(clathrate_reseed() == CLATHRATE_OK);

    /* Explicit XDRBG-512 handle with strict hybrid quorum */
    assert(clathrate_new(
        CLATHRATE_STRENGTH_512,
        CLATHRATE_LOCK_BEST_EFFORT,
        CLATHRATE_FLAG_STRICT_HYBRID,
        &h512
    ) == CLATHRATE_OK);
    assert(h512 != NULL);

    memset(buf1, 0, sizeof(buf1));
    assert(clathrate_generate(h512, buf1, sizeof(buf1), alpha, sizeof(alpha) - 1) == CLATHRATE_OK);
    assert(!is_all_zero(buf1, sizeof(buf1)));
    {
        uint64_t hu = 0;
        uint64_t hb = 0;
        double hf = -1.0;
        assert(clathrate_handle_u64(h512, &hu) == CLATHRATE_OK);
        assert(clathrate_handle_uniform_u64(h512, 777, &hb) == CLATHRATE_OK);
        assert(hb < 777);
        assert(clathrate_handle_f64_01(h512, &hf) == CLATHRATE_OK);
        assert(hf >= 0.0 && hf < 1.0);
    }
    assert(clathrate_handle_reseed(h512, NULL, 0) == CLATHRATE_OK);
    clathrate_free(h512);
    clathrate_free(NULL);

    /* Exact liboqs function-pointer signature compatibility */
    oqs_cb(NULL, 0);
    oqs_cb(oqs_buf, sizeof(oqs_buf));
    assert(!is_all_zero(oqs_buf, sizeof(oqs_buf)));

    /* Typed & unbiased C RNG helpers (checked + direct-return) */
    {
        uint32_t u32_val = 0;
        uint64_t u64_val = 0;
        double f64_val = -1.0;
        size_t iter;

        assert(clathrate_u32(NULL) == CLATHRATE_ERR_NULL_PTR);
        assert(clathrate_uniform_u32(0, &u32_val) == CLATHRATE_ERR_INVALID_ARG);
        assert(clathrate_uniform_u64(0, &u64_val) == CLATHRATE_ERR_INVALID_ARG);

        assert(clathrate_u32(&u32_val) == CLATHRATE_OK);
        assert(clathrate_u64(&u64_val) == CLATHRATE_OK);
        assert(clathrate_f64_01(&f64_val) == CLATHRATE_OK);
        assert(f64_val >= 0.0 && f64_val < 1.0);

        /* arc4random_uniform semantics on degenerate bounds 0 and 1 */
        assert(clathrate_rng_uniform_u32(0) == 0);
        assert(clathrate_rng_uniform_u32(1) == 0);
        assert(clathrate_rng_uniform_u64(0) == 0);
        assert(clathrate_rng_uniform_u64(1) == 0);

        for (iter = 0; iter < 64; ++iter) {
            uint32_t r32 = clathrate_rng_uniform_u32(13);
            uint64_t r64 = clathrate_rng_uniform_u64(1000003ULL);
            double rf = clathrate_rng_f64_01();
            assert(r32 < 13);
            assert(r64 < 1000003ULL);
            assert(rf >= 0.0 && rf < 1.0);
        }
        (void)clathrate_rng_u32();
        (void)clathrate_rng_u64();
    }

    printf("SIGABRT=%d\n", SIGABRT);
    return 0;
}
"#;

    let abort_program = r#"
#include "clathrate.h"
#include <stdio.h>
#ifdef _WIN32
#include <crtdbg.h>
#include <stdlib.h>
#endif

int main(void) {
#ifdef _WIN32
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
#endif
    /* Must fail closed via abort() when non-zero bytes requested with NULL buffer */
    clathrate_oqs_randombytes(NULL, 32);
    printf("UNREACHABLE_AFTER_ABORT\n");
    return 0;
}
"#;

    fs::write(&c_src, c_program).unwrap();

    #[cfg(unix)]
    let compile_out = {
        let cc = env::var("CC").unwrap_or_else(|_| "cc".to_string());
        Command::new(&cc)
            .arg("-std=c11")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Wpedantic")
            .arg("-Werror")
            .arg("-I")
            .arg(&include_dir)
            .arg(&c_src)
            .arg(&staticlib)
            .arg("-lpthread")
            .arg("-ldl")
            .arg("-lm")
            .arg("-o")
            .arg(&c_bin)
            .output()
            .expect("failed to invoke C compiler")
    };

    #[cfg(windows)]
    let (cl_exe, msvc_env, win_native_libs) = {
        let libs = query_windows_native_static_libs(
            &cargo,
            workspace_dir,
            &cargo_profile,
            target_triple.as_deref(),
            target_dir,
        );
        let (cl, env_map) = resolve_msvc_cl_env(&tmp_dir);
        (cl, env_map, libs)
    };

    #[cfg(windows)]
    let compile_out = {
        let obj_arg = format!("/Fo:{}", tmp_dir.join("smoke.obj").display());
        let exe_arg = format!("/Fe:{}", c_bin.display());
        let mut cmd = Command::new(&cl_exe);
        cmd.env_clear()
            .envs(msvc_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .args([
                "/nologo",
                "/std:c11",
                "/TC",
                "/W4",
                "/WX",
                "/MD",
                "/UNDEBUG",
                "/D_CRT_SECURE_NO_WARNINGS",
                "/I",
            ])
            .arg(&include_dir)
            .arg(&obj_arg)
            .arg(&exe_arg)
            .arg(&c_src)
            .arg("/link")
            .arg(&staticlib)
            .args(&win_native_libs);
        cmd.output().expect("failed to invoke MSVC cl.exe")
    };

    if !compile_out.status.success() {
        let _ = fs::remove_dir_all(&tmp_dir);
        panic!(
            "C compiler failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&compile_out.stdout),
            String::from_utf8_lossy(&compile_out.stderr)
        );
    }

    let run_out = Command::new(&c_bin)
        .output()
        .expect("failed to execute compiled C smoke binary");
    assert!(
        run_out.status.success(),
        "C smoke binary failed with status {:?}:\nstderr: {}",
        run_out.status,
        String::from_utf8_lossy(&run_out.stderr)
    );
    let smoke_stdout = String::from_utf8_lossy(&run_out.stdout);
    let expected_sigabrt: i32 = smoke_stdout
        .lines()
        .find_map(|line| line.strip_prefix("SIGABRT="))
        .expect("smoke_bin did not emit SIGABRT=<num>")
        .trim()
        .parse()
        .expect("invalid SIGABRT integer");
    assert!(expected_sigabrt > 0, "expected positive SIGABRT number");

    // Compile and run fail-closed abort() test
    let abort_src = tmp_dir.join("abort_check.c");
    let abort_bin = if cfg!(windows) {
        tmp_dir.join("abort_bin.exe")
    } else {
        tmp_dir.join("abort_bin")
    };
    fs::write(&abort_src, abort_program).unwrap();

    #[cfg(unix)]
    let abort_compile = {
        let cc = env::var("CC").unwrap_or_else(|_| "cc".to_string());
        Command::new(&cc)
            .arg("-std=c11")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg("-I")
            .arg(&include_dir)
            .arg(&abort_src)
            .arg(&staticlib)
            .arg("-lpthread")
            .arg("-ldl")
            .arg("-lm")
            .arg("-o")
            .arg(&abort_bin)
            .output()
            .expect("failed to compile abort_check.c")
    };

    #[cfg(windows)]
    let abort_compile = {
        let obj_arg = format!("/Fo:{}", tmp_dir.join("abort_check.obj").display());
        let exe_arg = format!("/Fe:{}", abort_bin.display());
        let mut cmd = Command::new(&cl_exe);
        cmd.env_clear()
            .envs(msvc_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .args([
                "/nologo",
                "/std:c11",
                "/TC",
                "/W4",
                "/WX",
                "/MD",
                "/UNDEBUG",
                "/D_CRT_SECURE_NO_WARNINGS",
                "/I",
            ])
            .arg(&include_dir)
            .arg(&obj_arg)
            .arg(&exe_arg)
            .arg(&abort_src)
            .arg("/link")
            .arg(&staticlib)
            .args(&win_native_libs);
        cmd.output()
            .expect("failed to compile abort_check.c with cl.exe")
    };

    assert!(
        abort_compile.status.success(),
        "abort_check.c failed to compile:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&abort_compile.stdout),
        String::from_utf8_lossy(&abort_compile.stderr)
    );

    let abort_run = Command::new(&abort_bin)
        .output()
        .expect("failed to run abort_bin");
    let _ = fs::remove_dir_all(&tmp_dir);

    assert!(
        !String::from_utf8_lossy(&abort_run.stdout).contains("UNREACHABLE_AFTER_ABORT"),
        "clathrate_oqs_randombytes(NULL, 32) returned instead of aborting"
    );
    #[cfg(unix)]
    {
        assert_eq!(
            abort_run.status.code(),
            None,
            "clathrate_oqs_randombytes(NULL, 32) exited normally with code {:?} instead of aborting",
            abort_run.status.code()
        );
        assert_eq!(
            abort_run.status.signal(),
            Some(expected_sigabrt),
            "clathrate_oqs_randombytes(NULL, 32) must terminate with SIGABRT ({expected_sigabrt}), got status {:?}",
            abort_run.status
        );
    }
    #[cfg(windows)]
    {
        let _ = expected_sigabrt;
        assert!(
            !abort_run.status.success() && abort_run.status.code() != Some(0),
            "clathrate_oqs_randombytes(NULL, 32) must fail closed on Windows, got {:?}",
            abort_run.status
        );
    }
}
