// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

use std::env;
use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Command;

fn resolve_cargo_build_layout() -> (Option<String>, String, PathBuf) {
    let exe = env::current_exe()
        .expect("failed to query current test executable path")
        .canonicalize()
        .expect("failed to canonicalize current test executable path");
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

    let staticlib = artifact_dir.join("libclathrate.a");
    assert!(
        staticlib.exists(),
        "expected staticlib at {}",
        staticlib.display()
    );

    let tmp_dir = env::temp_dir().join(format!("clathrate_c_smoke_{}", std::process::id()));
    fs::create_dir_all(&tmp_dir).unwrap();
    let c_src = tmp_dir.join("smoke.c");
    let c_bin = tmp_dir.join("smoke_bin");

    let c_program = r#"
#include "clathrate.h"
#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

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

int main(void) {
    /* Must fail closed via abort() when non-zero bytes requested with NULL buffer */
    clathrate_oqs_randombytes(NULL, 32);
    return 0;
}
"#;

    fs::write(&c_src, c_program).unwrap();

    let cc = env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let mut compile = Command::new(&cc);
    compile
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
        .arg(&c_bin);

    let compile_out = compile.output().expect("failed to invoke C compiler");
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
    let abort_bin = tmp_dir.join("abort_bin");
    fs::write(&abort_src, abort_program).unwrap();
    let abort_compile = Command::new(&cc)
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
        .expect("failed to compile abort_check.c");
    assert!(
        abort_compile.status.success(),
        "abort_check.c failed to compile"
    );

    let abort_run = Command::new(&abort_bin)
        .output()
        .expect("failed to run abort_bin");
    let _ = fs::remove_dir_all(&tmp_dir);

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
