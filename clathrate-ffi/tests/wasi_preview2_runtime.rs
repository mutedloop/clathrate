// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

//! WASI Preview 2 (`wasm32-wasip2`) runtime integration consumer and runner regressions (`#21` / `RB-04`).
//!
//! - On `wasm32-wasip2`, exercises initialization, steady-state `execution_context_token()`
//!   stability across call depths, byte generation (`0`, `1`, `32`, `256`, and `4096` bytes),
//!   call-limit and explicit reseeding, prediction-resistant requests, typed samplers, C ABI
//!   entrypoints, and documented fail-closed error handling (`AlphaTooLong`, unsupported
//!   `LockPolicy::Strict`, unavailable `CpuHwRngSource`, invalid C ABI arguments, and post-error
//!   recovery) without statistical randomness assertions or secret logging.
//! - When `CLATHRATE_WASI_TRAP_PROBE=abort_oqs_null` is set on `wasm32-wasip2`, triggers the
//!   documented fail-closed `clathrate_oqs_randombytes(NULL, 16)` abort so
//!   `tools/wasi_preview2_runner.py` can verify end-to-end that WebAssembly `unreachable` traps
//!   produce a non-zero exit status in Wasmtime.
//! - On Unix/Windows hosts under `cargo test --workspace`, validates steady-state context-token
//!   call-depth stability and runs `tools/wasi_preview2_runner.py --self-test`.

use clathrate::sys::{OsPlatform, PlatformHooks};

#[inline(never)]
fn sample_token_nested(depth: usize) -> [u8; 24] {
    if depth == 0 {
        std::hint::black_box(OsPlatform::execution_context_token())
    } else {
        let pad = std::hint::black_box([depth as u64; 8]);
        let tok = sample_token_nested(depth - 1);
        std::hint::black_box(pad);
        tok
    }
}

#[cfg(all(target_arch = "wasm32", target_os = "wasi", target_env = "p2"))]
mod wasi_p2 {
    use super::sample_token_nested;
    use std::env;
    use std::io::{self, Write};
    use std::ptr;

    use clathrate::core_rbg::{EntropySource, MAX_ALPHA_BYTES, SourceReadError, XdrbgError};
    use clathrate::sys::{OsPlatform, PageError, PlatformHooks};
    use clathrate::{
        CLATHRATE_ERR_ALPHA_TOO_LONG, CLATHRATE_ERR_INVALID_ARG, CLATHRATE_ERR_NULL_PTR,
        CLATHRATE_ERR_PAGE_ALLOC, CLATHRATE_FLAG_NONE, CLATHRATE_LOCK_BEST_EFFORT,
        CLATHRATE_LOCK_STRICT, CLATHRATE_OK, CLATHRATE_STRENGTH_256, CLATHRATE_STRENGTH_512,
        ClathrateHandle, ClathrateRbg256, ClathrateRbg512, ClathrateRbgConfig, ClathrateRbgError,
        ClathrateRng256, CpuHwRngSource, CpuJitterSource, GlobalClathrateRbg, GlobalClathrateRng,
        LockPolicy, OsEntropySource, RbgRngExt, clathrate_f64_01, clathrate_fill,
        clathrate_fill_pr, clathrate_fill_with_alpha, clathrate_free, clathrate_generate,
        clathrate_generate_pr, clathrate_handle_f64_01, clathrate_handle_reseed,
        clathrate_handle_u64, clathrate_handle_uniform_u64, clathrate_new,
        clathrate_oqs_randombytes, clathrate_reseed, clathrate_u32, clathrate_u64,
        clathrate_uniform_u32, clathrate_uniform_u64, global_fill, global_fill_pr,
        global_fill_with_alpha, global_reseed,
    };

    const SENTINEL_PRE: u8 = 0xA5;
    const SENTINEL_POST: u8 = 0x5A;
    const GUARD_LEN: usize = 8;
    const LENGTH_MATRIX: [usize; 5] = [0, 1, 32, 256, 4096];

    enum TrapProbeMode {
        Disabled,
        AbortOqsNull,
    }

    fn parse_trap_probe_mode() -> TrapProbeMode {
        match env::var("CLATHRATE_WASI_TRAP_PROBE").as_deref() {
            Err(env::VarError::NotPresent) | Ok("") | Ok("0") => TrapProbeMode::Disabled,
            Ok("abort_oqs_null") => TrapProbeMode::AbortOqsNull,
            other => panic!(
                "CLATHRATE_WASI_TRAP_PROBE must be unset, 0, or abort_oqs_null (got {other:?})"
            ),
        }
    }

    fn current_profile() -> &'static str {
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    }

    fn assert_all_zero(buf: &[u8], context: &str) {
        if let Some(idx) = buf.iter().position(|&b| b != 0) {
            panic!(
                "{context}: expected zeroized buffer of len {}, found non-zero byte at index {idx}",
                buf.len()
            );
        }
    }

    fn verify_guarded_fill<F>(req_len: usize, mut op: F)
    where
        F: FnMut(&mut [u8]) -> Result<(), ClathrateRbgError>,
    {
        let total = GUARD_LEN + req_len + GUARD_LEN;
        let mut backing = vec![0u8; total];
        backing[..GUARD_LEN].fill(SENTINEL_PRE);
        backing[GUARD_LEN..GUARD_LEN + req_len].fill(0x3C);
        backing[GUARD_LEN + req_len..].fill(SENTINEL_POST);

        let slice = &mut backing[GUARD_LEN..GUARD_LEN + req_len];
        assert_eq!(slice.len(), req_len);
        op(slice).expect("guarded byte generation must succeed");

        assert!(
            backing[..GUARD_LEN].iter().all(|&b| b == SENTINEL_PRE),
            "leading guard bytes clobbered for req_len={req_len}"
        );
        assert!(
            backing[GUARD_LEN + req_len..]
                .iter()
                .all(|&b| b == SENTINEL_POST),
            "trailing guard bytes clobbered for req_len={req_len}"
        );
    }

    fn verify_platform_and_unsupported_features() -> bool {
        assert_eq!(core::mem::size_of::<usize>(), 4, "wasm32 pointer width");

        // Regression check: WASI execution_context_token() must remain invariant across stack depths.
        let tok_direct = OsPlatform::execution_context_token();
        let tok_shallow = sample_token_nested(1);
        let tok_deep = sample_token_nested(6);
        assert_eq!(tok_direct, [0u8; 24]);
        assert_eq!(tok_direct, tok_shallow);
        assert_eq!(tok_direct, tok_deep);

        // OsEntropySource (`wasi:random/random`) must pull exact requested lengths and reject empty slices.
        let mut os_src = OsEntropySource::new();
        assert_eq!(os_src.pull_raw_bytes(&mut []), Err(SourceReadError));
        let mut raw_os = [0u8; 32];
        assert_eq!(os_src.pull_raw_bytes(&mut raw_os), Ok(32));

        // Unsupported feature 1: CPU hardware TRNG instructions (`RDSEED`/`RNDRRS`) do not exist on wasm32.
        assert!(
            !CpuHwRngSource::is_available(),
            "CpuHwRngSource must report unavailable on wasm32-wasip2"
        );
        let mut hw_src = CpuHwRngSource::new();
        let mut hw_buf = [0xEEu8; 16];
        assert_eq!(hw_src.pull_raw_bytes(&mut hw_buf), Err(SourceReadError));
        assert_all_zero(&hw_buf, "failed CpuHwRngSource read");

        // Unsupported feature 2: Strict OS page locking (`mlock`/`VirtualLock`) is unavailable in WASM linear memory.
        let strict_cfg = ClathrateRbgConfig {
            lock_policy: LockPolicy::Strict,
            ..Default::default()
        };
        assert!(matches!(
            ClathrateRbg256::new(strict_cfg),
            Err(ClathrateRbgError::Page(PageError::MemoryLockRefused))
        ));
        assert!(matches!(
            ClathrateRbg512::new_lazy(strict_cfg),
            Err(ClathrateRbgError::Page(PageError::MemoryLockRefused))
        ));

        CpuJitterSource::is_available()
    }

    fn verify_rust_rbg_lifecycle_lengths_and_errors() {
        // Lazy initialization defers seeding until the first generate/reseed call.
        let mut lazy256 =
            ClathrateRbg256::new_lazy(ClathrateRbgConfig::default()).expect("new_lazy 256");
        assert_eq!(lazy256.reseed_count(), 0);
        let status = lazy256.protection_status();
        assert!(status.allocated_bytes >= 64);
        assert_eq!(status.page_size, 64);
        assert!(!status.memory_locked);
        assert!(!status.wipe_on_fork);
        assert!(!status.excluded_from_dumps);

        verify_guarded_fill(32, |dst| lazy256.generate(dst, b"wasi-lazy-first"));
        assert_eq!(lazy256.reseed_count(), 1);

        // Call-bounded reseed amortization (must NOT re-instantiate on every call).
        let bounded_cfg = ClathrateRbgConfig {
            max_calls_between_reseeds: 2,
            ..Default::default()
        };
        let mut rbg256 = ClathrateRbg256::new(bounded_cfg).expect("new 256");
        assert_eq!(rbg256.reseed_count(), 1);

        verify_guarded_fill(1, |dst| rbg256.generate(dst, b"call-1"));
        assert_eq!(
            rbg256.reseed_count(),
            1,
            "first generate within max_calls_between_reseeds=2 must not reseed"
        );
        verify_guarded_fill(32, |dst| rbg256.generate(dst, b"call-2"));
        assert_eq!(
            rbg256.reseed_count(),
            1,
            "second generate within max_calls_between_reseeds=2 must not reseed"
        );
        verify_guarded_fill(64, |dst| rbg256.generate(dst, b"call-3-auto-reseed"));
        assert_eq!(
            rbg256.reseed_count(),
            2,
            "third generate exceeding max_calls_between_reseeds=2 must auto-reseed once"
        );

        // Explicit reseed and prediction-resistant request.
        let credited = rbg256
            .reseed_with_alpha(b"wasi-explicit-reseed")
            .expect("explicit reseed");
        assert!(
            credited >= 256_000,
            "unexpected credited millibits: {credited}"
        );
        assert_eq!(rbg256.reseed_count(), 3);

        verify_guarded_fill(32, |dst| rbg256.generate(dst, &[]));
        assert_eq!(rbg256.reseed_count(), 3);

        verify_guarded_fill(32, |dst| rbg256.generate_pr(dst, b"wasi-pr"));
        assert_eq!(rbg256.reseed_count(), 4);

        // Exercise full byte-length matrix across ClathrateRbg256, ClathrateRbg512, and global pool.
        let mut rbg512 = ClathrateRbg512::new(ClathrateRbgConfig::default()).expect("new 512");
        assert_eq!(rbg512.reseed_count(), 1);

        let max_alpha = [0x42u8; MAX_ALPHA_BYTES];
        for &len in &LENGTH_MATRIX {
            verify_guarded_fill(len, |dst| rbg256.generate(dst, &max_alpha));
            verify_guarded_fill(len, |dst| rbg512.generate(dst, b"wasi-512"));
            verify_guarded_fill(len, global_fill);
            verify_guarded_fill(len, |dst| global_fill_with_alpha(dst, b"wasi-global-alpha"));
        }
        assert_eq!(rbg512.reseed_count(), 1);
        verify_guarded_fill(64, |dst| global_fill_pr(dst, b"wasi-global-pr"));
        global_reseed().expect("global_reseed on WASI");

        // Documented error handling: oversized alpha (> 84 B) fails closed, zeroizes dest, and recovers.
        let oversized_alpha = [0x77u8; MAX_ALPHA_BYTES + 1];
        let reseeds_before_err = rbg256.reseed_count();
        let mut dirty = [0xCCu8; 32];
        let err = rbg256
            .generate(&mut dirty, &oversized_alpha)
            .expect_err("alpha > 84 B must fail");
        assert_eq!(
            err,
            ClathrateRbgError::Drbg(XdrbgError::AlphaTooLong {
                len: MAX_ALPHA_BYTES + 1,
                max: MAX_ALPHA_BYTES,
            })
        );
        assert_all_zero(&dirty, "oversized alpha ClathrateRbg256::generate");
        assert_eq!(rbg256.reseed_count(), reseeds_before_err);

        assert_eq!(
            rbg256.reseed_with_alpha(&oversized_alpha),
            Err(ClathrateRbgError::Drbg(XdrbgError::AlphaTooLong {
                len: MAX_ALPHA_BYTES + 1,
                max: MAX_ALPHA_BYTES,
            }))
        );

        let mut global_dirty = [0xDDu8; 32];
        assert_eq!(
            global_fill_with_alpha(&mut global_dirty, &oversized_alpha),
            Err(ClathrateRbgError::Drbg(XdrbgError::AlphaTooLong {
                len: MAX_ALPHA_BYTES + 1,
                max: MAX_ALPHA_BYTES,
            }))
        );
        assert_all_zero(&global_dirty, "oversized alpha global_fill_with_alpha");

        // Recovery after rejected requests on both isolated engine and global pool.
        verify_guarded_fill(32, |dst| rbg256.generate(dst, &max_alpha));
        verify_guarded_fill(32, |dst| global_fill_with_alpha(dst, &max_alpha));

        // Checked typed helpers and infallible RNG wrappers (bounded range / interval invariants only).
        let _ = rbg256.try_u32().expect("try_u32");
        let _ = rbg256.try_u64().expect("try_u64");
        let _ = GlobalClathrateRbg.try_u64().expect("global try_u64");
        assert_eq!(rbg256.try_uniform_u32(0).expect("bound 0"), 0);
        assert_eq!(rbg256.try_uniform_u32(1).expect("bound 1"), 0);
        assert!(rbg256.try_uniform_u64(19).expect("bound 19") < 19);
        let f32_v = rbg256.try_f32_01().expect("try_f32_01");
        assert!((0.0..1.0).contains(&f32_v));
        let f64_v = rbg256.try_f64_01().expect("try_f64_01");
        assert!((0.0..1.0).contains(&f64_v));

        let mut rng256 = ClathrateRng256::new(ClathrateRbgConfig::default()).expect("rng256");
        let mut rng_buf = [0u8; 24];
        rng256.fill(&mut rng_buf);
        assert!(rng256.uniform_u64(23) < 23);
        assert!((0.0..1.0).contains(&GlobalClathrateRng.f64_01()));

        #[cfg(feature = "rand-core")]
        {
            use rand_core::{Rng, TryRng};
            let mut rc_buf = [0u8; 16];
            GlobalClathrateRbg
                .try_fill_bytes(&mut rc_buf)
                .expect("TryRng::try_fill_bytes");
            let _ = GlobalClathrateRbg
                .try_next_u64()
                .expect("TryRng::try_next_u64");
            let mut inf_rng = GlobalClathrateRng;
            inf_rng.fill_bytes(&mut rc_buf);
            let _ = inf_rng.next_u32();
        }
    }

    fn verify_c_abi_surface_and_error_recovery() {
        // Invalid initialization arguments and unsupported strict lock on WASI.
        assert_eq!(
            unsafe {
                clathrate_new(
                    CLATHRATE_STRENGTH_256,
                    CLATHRATE_LOCK_BEST_EFFORT,
                    CLATHRATE_FLAG_NONE,
                    ptr::null_mut(),
                )
            },
            CLATHRATE_ERR_NULL_PTR
        );

        let mut bad_handle: *mut ClathrateHandle = ptr::dangling_mut();
        assert_eq!(
            unsafe {
                clathrate_new(
                    128,
                    CLATHRATE_LOCK_BEST_EFFORT,
                    CLATHRATE_FLAG_NONE,
                    &mut bad_handle,
                )
            },
            CLATHRATE_ERR_INVALID_ARG
        );
        assert!(bad_handle.is_null());

        bad_handle = ptr::dangling_mut();
        assert_eq!(
            unsafe {
                clathrate_new(
                    CLATHRATE_STRENGTH_256,
                    99,
                    CLATHRATE_FLAG_NONE,
                    &mut bad_handle,
                )
            },
            CLATHRATE_ERR_INVALID_ARG
        );
        assert!(bad_handle.is_null());

        bad_handle = ptr::dangling_mut();
        assert_eq!(
            unsafe {
                clathrate_new(
                    CLATHRATE_STRENGTH_256,
                    CLATHRATE_LOCK_BEST_EFFORT,
                    0x8000_0000,
                    &mut bad_handle,
                )
            },
            CLATHRATE_ERR_INVALID_ARG
        );
        assert!(bad_handle.is_null());

        bad_handle = ptr::dangling_mut();
        assert_eq!(
            unsafe {
                clathrate_new(
                    CLATHRATE_STRENGTH_256,
                    CLATHRATE_LOCK_STRICT,
                    CLATHRATE_FLAG_NONE,
                    &mut bad_handle,
                )
            },
            CLATHRATE_ERR_PAGE_ALLOC
        );
        assert!(bad_handle.is_null());

        // Valid 256-bit and 512-bit C handles.
        let mut h256: *mut ClathrateHandle = ptr::null_mut();
        let mut h512: *mut ClathrateHandle = ptr::null_mut();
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
        assert!(!h256.is_null());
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
        assert!(!h512.is_null());

        let alpha = b"wasi-c-abi";
        for &len in &LENGTH_MATRIX {
            let mut buf = vec![0u8; len.max(1)];
            let ptr_out = if len == 0 {
                ptr::null_mut()
            } else {
                buf.as_mut_ptr()
            };
            assert_eq!(
                unsafe { clathrate_generate(h256, ptr_out, len, alpha.as_ptr(), alpha.len()) },
                CLATHRATE_OK
            );
            assert_eq!(
                unsafe { clathrate_generate(h512, ptr_out, len, ptr::null(), 0) },
                CLATHRATE_OK
            );
            assert_eq!(unsafe { clathrate_fill(ptr_out, len) }, CLATHRATE_OK);
            assert_eq!(
                unsafe { clathrate_fill_with_alpha(ptr_out, len, alpha.as_ptr(), alpha.len()) },
                CLATHRATE_OK
            );
        }

        let mut pr_buf = [0u8; 32];
        assert_eq!(
            unsafe {
                clathrate_generate_pr(
                    h256,
                    pr_buf.as_mut_ptr(),
                    pr_buf.len(),
                    alpha.as_ptr(),
                    alpha.len(),
                )
            },
            CLATHRATE_OK
        );
        assert_eq!(
            unsafe { clathrate_handle_reseed(h256, alpha.as_ptr(), alpha.len()) },
            CLATHRATE_OK
        );
        assert_eq!(
            unsafe {
                clathrate_fill_pr(
                    pr_buf.as_mut_ptr(),
                    pr_buf.len(),
                    alpha.as_ptr(),
                    alpha.len(),
                )
            },
            CLATHRATE_OK
        );
        assert_eq!(clathrate_reseed(), CLATHRATE_OK);

        // C ABI error status codes, buffer zeroization, and handle recovery.
        let oversized = [0x55u8; MAX_ALPHA_BYTES + 1];
        let mut c_dirty = [0xABu8; 32];
        assert_eq!(
            unsafe {
                clathrate_generate(
                    h256,
                    c_dirty.as_mut_ptr(),
                    c_dirty.len(),
                    oversized.as_ptr(),
                    oversized.len(),
                )
            },
            CLATHRATE_ERR_ALPHA_TOO_LONG
        );
        assert_all_zero(&c_dirty, "oversized alpha clathrate_generate");

        c_dirty.fill(0xAB);
        assert_eq!(
            unsafe {
                clathrate_generate(h256, c_dirty.as_mut_ptr(), c_dirty.len(), ptr::null(), 4)
            },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_all_zero(&c_dirty, "null alpha clathrate_generate");

        assert_eq!(
            unsafe { clathrate_generate(h256, ptr::null_mut(), 16, ptr::null(), 0) },
            CLATHRATE_ERR_NULL_PTR
        );

        let mut u32_out = 99u32;
        let mut u64_out = 99u64;
        let mut f64_out = -1.0f64;
        assert_eq!(
            unsafe { clathrate_uniform_u32(0, &mut u32_out) },
            CLATHRATE_ERR_INVALID_ARG
        );
        assert_eq!(u32_out, 0);
        assert_eq!(
            unsafe { clathrate_uniform_u64(0, &mut u64_out) },
            CLATHRATE_ERR_INVALID_ARG
        );
        assert_eq!(u64_out, 0);
        assert_eq!(
            unsafe { clathrate_handle_uniform_u64(h256, 0, &mut u64_out) },
            CLATHRATE_ERR_INVALID_ARG
        );
        assert_eq!(u64_out, 0);

        // Recovery after C ABI errors on the same handle and global pool.
        assert_eq!(unsafe { clathrate_u32(&mut u32_out) }, CLATHRATE_OK);
        assert_eq!(unsafe { clathrate_u64(&mut u64_out) }, CLATHRATE_OK);
        assert_eq!(
            unsafe { clathrate_uniform_u32(11, &mut u32_out) },
            CLATHRATE_OK
        );
        assert!(u32_out < 11);
        assert_eq!(unsafe { clathrate_f64_01(&mut f64_out) }, CLATHRATE_OK);
        assert!((0.0..1.0).contains(&f64_out));
        assert_eq!(
            unsafe { clathrate_handle_u64(h256, &mut u64_out) },
            CLATHRATE_OK
        );
        assert_eq!(
            unsafe { clathrate_handle_uniform_u64(h256, 17, &mut u64_out) },
            CLATHRATE_OK
        );
        assert!(u64_out < 17);
        assert_eq!(
            unsafe { clathrate_handle_f64_01(h256, &mut f64_out) },
            CLATHRATE_OK
        );
        assert!((0.0..1.0).contains(&f64_out));

        let mut recover_buf = [0u8; 32];
        assert_eq!(
            unsafe {
                clathrate_generate(
                    h256,
                    recover_buf.as_mut_ptr(),
                    recover_buf.len(),
                    alpha.as_ptr(),
                    alpha.len(),
                )
            },
            CLATHRATE_OK
        );

        let mut oqs_buf = [0u8; 32];
        unsafe {
            clathrate_oqs_randombytes(oqs_buf.as_mut_ptr(), 0);
            clathrate_oqs_randombytes(ptr::null_mut(), 0);
            clathrate_oqs_randombytes(oqs_buf.as_mut_ptr(), oqs_buf.len());
        }

        unsafe {
            clathrate_free(h256);
            clathrate_free(h512);
            clathrate_free(ptr::null_mut());
        }
    }

    #[test]
    fn wasi_preview2_public_api_and_error_contracts() {
        if matches!(parse_trap_probe_mode(), TrapProbeMode::AbortOqsNull) {
            println!("\nCLATHRATE_WASI_TRAP_PROBE_ENTER abort_oqs_null");
            io::stdout().flush().expect("flush pre-trap probe stdout");
            // Deliberate fail-closed abort probe (`unreachable` trap on wasm32-wasip2).
            // Do not call `unreachable!()` or `panic!()` afterward: if the callback ever
            // returned instead of aborting, returning cleanly here ensures the runner rejects
            // the run rather than mistaking a test-harness panic for the production abort.
            unsafe {
                clathrate_oqs_randombytes(ptr::null_mut(), 16);
            }
            println!("CLATHRATE_WASI_TRAP_PROBE_RETURNED abort_oqs_null");
            io::stdout().flush().expect("flush post-trap probe stdout");
            return;
        }

        let jitter_available = verify_platform_and_unsupported_features();
        verify_rust_rbg_lifecycle_lengths_and_errors();
        verify_c_abi_surface_and_error_recovery();

        println!(
            "\nCLATHRATE_WASI_P2_PROBE {{\"schema_version\":1,\"issue\":21,\"target\":\"wasm32-wasip2\",\"profile\":\"{}\",\"rand_core_enabled\":{},\"pointer_width_bits\":32,\"strict_lock_rejected\":true,\"hw_rng_available\":false,\"jitter_timer_available\":{},\"byte_lengths_verified\":[0,1,32,256,4096],\"status\":\"PASS\"}}",
            current_profile(),
            cfg!(feature = "rand-core"),
            jitter_available,
        );
        io::stdout().flush().expect("flush WASI probe stdout");
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn host_context_token_call_depth_stability() {
    let tok_direct = OsPlatform::execution_context_token();
    let tok_nested = sample_token_nested(5);
    assert_eq!(
        tok_direct, tok_nested,
        "execution_context_token() must not vary with call-stack depth"
    );
}

#[cfg(all(unix, not(miri)))]
#[test]
fn wasi_preview2_runner_verifier_regressions() {
    if std::env::var("CLATHRATE_SKIP_EXTERNAL_PYTHON_WASI").as_deref() == Ok("1") {
        eprintln!(
            "EXPLICITLY SKIPPED wasi_preview2_runner_verifier_regressions \
             because CLATHRATE_SKIP_EXTERNAL_PYTHON_WASI=1 was set"
        );
        return;
    }

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let runner_py = repo_root.join("tools").join("wasi_preview2_runner.py");
    let out = std::process::Command::new("python3")
        .args([
            "-BOO",
            runner_py.to_str().expect("runner path"),
            "--self-test",
        ])
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "failed to invoke `python3 -BOO` for WASI Preview 2 runner self-tests \
                 (install python3 or set CLATHRATE_SKIP_EXTERNAL_PYTHON_WASI=1): {e}"
            )
        });
    assert!(
        out.status.success(),
        "wasi_preview2_runner.py --self-test failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
