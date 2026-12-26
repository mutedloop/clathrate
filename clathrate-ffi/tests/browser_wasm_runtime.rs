// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

//! Browser WebAssembly (`wasm32-unknown-unknown` + `wasm-js`) runtime consumer and runner regressions (`#22` / `RB-04`).
//!
//! - When compiled for `wasm32-unknown-unknown` with `--features wasm-js` and bound via
//!   `wasm-bindgen --target web`, exports deterministic status-code entrypoints executed inside
//!   real Headless Chromium via Playwright:
//!   1. Healthy WebCrypto suite (`clathrate_browser_run_healthy_suite`): verifies startup module
//!      initialization, `wasm32` platform hooks (`32`-bit pointers, `[0u8; 24]` context token
//!      stability across call depths, absent high-resolution/monotonic timers, unavailable
//!      `CpuHwRngSource` and `CpuJitterSource`, rejected `LockPolicy::Strict` and
//!      `strict_hybrid`), sentinel-guarded byte generation (`0`, `1`, `32`, `256`, `4096`, and
//!      `65,600` bytes across the `65,536`-byte WebCrypto `getRandomValues` chunk boundary),
//!      call-limit auto-reseeding, explicit `reseed_with_alpha`, `generate_pr`, `AlphaTooLong`
//!      rejection + buffer zeroization, checked/infallible samplers, `rand_core` 0.10 traits, and
//!      `clathrate_*` C ABI entrypoints without statistical randomness assertions or secret output.
//!   2. Controlled WebCrypto unavailability & exception suite
//!      (`clathrate_browser_run_unavailable_webcrypto_suite`): runs in isolated browser contexts
//!      where `globalThis.crypto` is `undefined`, `getRandomValues` is `undefined`, or
//!      `getRandomValues` throws an exception, verifying fail-closed `SysError::OsEntropyUnavailable`,
//!      `SourceReadError` + buffer zeroization, `HealthError::SourceReadFailed`,
//!      `HealthError::QuorumNotMet`, and `CLATHRATE_ERR_ENTROPY_HEALTH` without insecure fallback.
//!   3. Mid-session WebCrypto fault & recovery suite
//!      (`clathrate_browser_mid_fault_init` / `verify_degraded` / `verify_recovered`): verifies
//!      fail-closed `reseed_with_alpha`, `generate_pr`, call-limit auto-reseed, and C ABI handle
//!      behavior when WebCrypto begins throwing after instantiation, followed by clean recovery.
//! - On Unix/Windows hosts under `cargo test --workspace`, verifies host `execution_context_token()`
//!   stability and runs `tools/browser_wasm_runner.py --self-test`.

#[cfg(all(target_arch = "wasm32", target_os = "unknown", feature = "wasm-js"))]
mod browser_wasm {
    use core::ptr;
    use core::sync::atomic::{AtomicI32, Ordering, compiler_fence};
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::sync::Mutex;

    use clathrate::core_rbg::{
        EntropySource, HealthError, MAX_ALPHA_BYTES, MonitoredSource, QuorumPolicy, SeedSource,
        SourceReadError, XdrbgError,
    };
    use clathrate::sys::{OsPlatform, PageError, PlatformHooks, SysError};
    use clathrate::{
        CLATHRATE_ERR_ALPHA_TOO_LONG, CLATHRATE_ERR_ENTROPY_HEALTH, CLATHRATE_ERR_INVALID_ARG,
        CLATHRATE_ERR_NULL_PTR, CLATHRATE_ERR_PAGE_ALLOC, CLATHRATE_FLAG_NONE,
        CLATHRATE_FLAG_STRICT_HYBRID, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_LOCK_STRICT,
        CLATHRATE_OK, CLATHRATE_STRENGTH_256, CLATHRATE_STRENGTH_512, ClathrateHandle,
        ClathrateRbg256, ClathrateRbg512, ClathrateRbgConfig, ClathrateRbgError, ClathrateRng256,
        CpuHwRngSource, CpuJitterSource, GlobalClathrateRbg, GlobalClathrateRng, LockPolicy,
        OsEntropySource, RbgRngExt, clathrate_f64_01, clathrate_fill, clathrate_fill_pr,
        clathrate_fill_with_alpha, clathrate_free, clathrate_generate, clathrate_generate_pr,
        clathrate_handle_f64_01, clathrate_handle_reseed, clathrate_handle_u64,
        clathrate_handle_uniform_u64, clathrate_new, clathrate_oqs_randombytes, clathrate_reseed,
        clathrate_u32, clathrate_u64, clathrate_uniform_u32, clathrate_uniform_u64, global_fill,
        global_fill_pr, global_fill_with_alpha, global_reseed,
    };

    const ALLOC_ALIGN: usize = 64;
    const MAX_TEST_ALLOC: usize = 1_048_576;
    const SENTINEL_PRE: u8 = 0xA5;
    const SENTINEL_POST: u8 = 0x5A;
    const GUARD_LEN: usize = 8;
    const LENGTH_MATRIX: [usize; 5] = [0, 1, 32, 256, 4096];
    const WEBCRYPTO_MULTI_QUOTA_LEN: usize = 65_600;

    static START_MARKER: AtomicI32 = AtomicI32::new(0);

    struct MidFaultSession {
        rbg256: ClathrateRbg256,
        c_handle: usize,
    }

    static MID_FAULT_SESSION: Mutex<Option<MidFaultSession>> = Mutex::new(None);

    #[test]
    fn browser_wasm_start_marker() {
        // Executed by `wasm.__wbindgen_start()` during `await init()` without touching WebCrypto
        // so both healthy and broken-WebCrypto browser contexts can initialize the Wasm module.
        START_MARKER.store(1, Ordering::SeqCst);
    }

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

    #[inline]
    fn is_all_zero(buf: &[u8]) -> bool {
        buf.iter().all(|&b| b == 0)
    }

    fn guarded_fill_ok<F>(req_len: usize, mut op: F) -> bool
    where
        F: FnMut(&mut [u8]) -> Result<(), ClathrateRbgError>,
    {
        let total = GUARD_LEN + req_len + GUARD_LEN;
        let mut backing = vec![0u8; total];
        backing[..GUARD_LEN].fill(SENTINEL_PRE);
        backing[GUARD_LEN..GUARD_LEN + req_len].fill(0x3C);
        backing[GUARD_LEN + req_len..].fill(SENTINEL_POST);

        let slice = &mut backing[GUARD_LEN..GUARD_LEN + req_len];
        if slice.len() != req_len || op(slice).is_err() {
            return false;
        }
        backing[..GUARD_LEN].iter().all(|&b| b == SENTINEL_PRE)
            && backing[GUARD_LEN + req_len..]
                .iter()
                .all(|&b| b == SENTINEL_POST)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn clathrate_browser_start_marker() -> i32 {
        START_MARKER.load(Ordering::SeqCst)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn clathrate_browser_profile_code() -> i32 {
        if cfg!(debug_assertions) { 1 } else { 2 }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn clathrate_browser_rand_core_code() -> i32 {
        if cfg!(feature = "rand-core") { 1 } else { 0 }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn clathrate_browser_alloc(len: usize) -> *mut u8 {
        if len == 0 || len > MAX_TEST_ALLOC {
            return ptr::null_mut();
        }
        let Ok(layout) = Layout::from_size_align(len, ALLOC_ALIGN) else {
            return ptr::null_mut();
        };
        unsafe { alloc_zeroed(layout) }
    }

    /// # Safety
    /// If `ptr` is non-null, `(ptr, len)` must match an active allocation from
    /// [`clathrate_browser_alloc`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn clathrate_browser_free(ptr: *mut u8, len: usize) {
        if ptr.is_null() || len == 0 || len > MAX_TEST_ALLOC {
            return;
        }
        let Ok(layout) = Layout::from_size_align(len, ALLOC_ALIGN) else {
            return;
        };
        for i in 0..len {
            unsafe {
                ptr::write_volatile(ptr.add(i), 0u8);
            }
        }
        compiler_fence(Ordering::SeqCst);
        unsafe {
            dealloc(ptr, layout);
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn clathrate_browser_run_healthy_suite() -> i32 {
        if core::mem::size_of::<usize>() != 4 {
            return -101;
        }
        let tok0 = OsPlatform::execution_context_token();
        if tok0 != [0u8; 24] || sample_token_nested(1) != tok0 || sample_token_nested(6) != tok0 {
            return -102;
        }
        if OsPlatform::sample_high_res_timer().is_some()
            || OsPlatform::monotonic_seconds().is_some()
        {
            return -103;
        }
        if CpuHwRngSource::is_available() || CpuJitterSource::is_available() {
            return -104;
        }

        let mut hw_src = CpuHwRngSource::new();
        let mut hw_buf = [0xEEu8; 16];
        if hw_src.pull_raw_bytes(&mut hw_buf) != Err(SourceReadError) || !is_all_zero(&hw_buf) {
            return -105;
        }

        let mut jit_src = CpuJitterSource::new();
        let mut jit_buf = [0xDDu8; 16];
        if jit_src.pull_raw_bytes(&mut jit_buf) != Err(SourceReadError) || !is_all_zero(&jit_buf) {
            return -106;
        }

        let mut os_src = OsEntropySource::new();
        if os_src.pull_raw_bytes(&mut []) != Err(SourceReadError) {
            return -107;
        }
        let mut raw_os = vec![0u8; WEBCRYPTO_MULTI_QUOTA_LEN];
        if os_src.pull_raw_bytes(&mut raw_os) != Ok(WEBCRYPTO_MULTI_QUOTA_LEN) {
            return -108;
        }

        // Strict page locking is unsupported in WebAssembly linear memory.
        let strict_lock_cfg = ClathrateRbgConfig {
            lock_policy: LockPolicy::Strict,
            ..Default::default()
        };
        if !matches!(
            ClathrateRbg256::new(strict_lock_cfg),
            Err(ClathrateRbgError::Page(PageError::MemoryLockRefused))
        ) {
            return -109;
        }
        if !matches!(
            ClathrateRbg512::new_lazy(strict_lock_cfg),
            Err(ClathrateRbgError::Page(PageError::MemoryLockRefused))
        ) {
            return -110;
        }

        // Strict hybrid and physical-source quorum fail closed on browser WASM (no physical source).
        if !matches!(
            ClathrateRbg256::new(ClathrateRbgConfig::strict_hybrid()),
            Err(ClathrateRbgError::Health(HealthError::QuorumNotMet {
                healthy_contributors: 1,
                min_required: 2,
            }))
        ) {
            return -111;
        }
        let phys_only_cfg = ClathrateRbgConfig {
            quorum: QuorumPolicy {
                min_healthy_sources: 1,
                require_physical_source: true,
            },
            ..Default::default()
        };
        if !matches!(
            ClathrateRbg256::new(phys_only_cfg),
            Err(ClathrateRbgError::Health(
                HealthError::PhysicalSourceRequired
            ))
        ) {
            return -112;
        }

        // Lazy initialization and protection status.
        let Ok(mut lazy256) = ClathrateRbg256::new_lazy(ClathrateRbgConfig::default()) else {
            return -120;
        };
        if lazy256.reseed_count() != 0 {
            return -121;
        }
        let status = lazy256.protection_status();
        if status.allocated_bytes < 64
            || status.page_size != 64
            || status.memory_locked
            || status.wipe_on_fork
            || status.excluded_from_dumps
        {
            return -122;
        }
        if !guarded_fill_ok(32, |dst| lazy256.generate(dst, b"browser-lazy-first"))
            || lazy256.reseed_count() != 1
        {
            return -123;
        }

        // Call-bounded reseed amortization + explicit reseed + prediction resistance.
        let bounded_cfg = ClathrateRbgConfig {
            max_calls_between_reseeds: 2,
            ..Default::default()
        };
        let Ok(mut rbg256) = ClathrateRbg256::new(bounded_cfg) else {
            return -124;
        };
        if rbg256.reseed_count() != 1 {
            return -125;
        }
        if !guarded_fill_ok(1, |dst| rbg256.generate(dst, b"call-1")) || rbg256.reseed_count() != 1
        {
            return -126;
        }
        if !guarded_fill_ok(32, |dst| rbg256.generate(dst, b"call-2")) || rbg256.reseed_count() != 1
        {
            return -127;
        }
        if !guarded_fill_ok(64, |dst| rbg256.generate(dst, b"call-3-auto-reseed"))
            || rbg256.reseed_count() != 2
        {
            return -128;
        }
        let Ok(credited) = rbg256.reseed_with_alpha(b"browser-explicit-reseed") else {
            return -129;
        };
        if credited < 256_000 || rbg256.reseed_count() != 3 {
            return -130;
        }
        if !guarded_fill_ok(32, |dst| rbg256.generate(dst, &[])) || rbg256.reseed_count() != 3 {
            return -131;
        }
        if !guarded_fill_ok(32, |dst| rbg256.generate_pr(dst, b"browser-pr"))
            || rbg256.reseed_count() != 4
        {
            return -132;
        }

        // Sentinel-guarded byte-length matrix across 256, 512, and global pool.
        let Ok(mut rbg512) = ClathrateRbg512::new(ClathrateRbgConfig::default()) else {
            return -133;
        };
        if rbg512.reseed_count() != 1 {
            return -134;
        }
        let max_alpha = [0x42u8; MAX_ALPHA_BYTES];
        for &len in &LENGTH_MATRIX {
            if !guarded_fill_ok(len, |dst| rbg256.generate(dst, &max_alpha)) {
                return -135;
            }
            if !guarded_fill_ok(len, |dst| rbg512.generate(dst, b"browser-512")) {
                return -136;
            }
            if !guarded_fill_ok(len, global_fill) {
                return -137;
            }
            if !guarded_fill_ok(len, |dst| global_fill_with_alpha(dst, b"browser-g-alpha")) {
                return -138;
            }
        }
        if rbg512.reseed_count() != 1 {
            return -139;
        }
        if !guarded_fill_ok(WEBCRYPTO_MULTI_QUOTA_LEN, |dst| {
            rbg512.generate(dst, b"multi-chunk-browser")
        }) {
            return -140;
        }
        if !guarded_fill_ok(64, |dst| global_fill_pr(dst, b"browser-global-pr"))
            || global_reseed().is_err()
        {
            return -141;
        }

        // Oversized alpha (> 84 B) error handling, buffer zeroization, and recovery.
        let oversized_alpha = [0x77u8; MAX_ALPHA_BYTES + 1];
        let reseeds_before = rbg256.reseed_count();
        let mut dirty = [0xCCu8; 32];
        if rbg256.generate(&mut dirty, &oversized_alpha)
            != Err(ClathrateRbgError::Drbg(XdrbgError::AlphaTooLong {
                len: MAX_ALPHA_BYTES + 1,
                max: MAX_ALPHA_BYTES,
            }))
            || !is_all_zero(&dirty)
            || rbg256.reseed_count() != reseeds_before
        {
            return -142;
        }
        if rbg256.reseed_with_alpha(&oversized_alpha)
            != Err(ClathrateRbgError::Drbg(XdrbgError::AlphaTooLong {
                len: MAX_ALPHA_BYTES + 1,
                max: MAX_ALPHA_BYTES,
            }))
        {
            return -143;
        }
        let mut global_dirty = [0xDDu8; 32];
        if global_fill_with_alpha(&mut global_dirty, &oversized_alpha)
            != Err(ClathrateRbgError::Drbg(XdrbgError::AlphaTooLong {
                len: MAX_ALPHA_BYTES + 1,
                max: MAX_ALPHA_BYTES,
            }))
            || !is_all_zero(&global_dirty)
        {
            return -144;
        }
        if !guarded_fill_ok(32, |dst| rbg256.generate(dst, &max_alpha))
            || !guarded_fill_ok(32, |dst| global_fill_with_alpha(dst, &max_alpha))
        {
            return -145;
        }

        // Checked typed samplers, infallible RNG wrappers, and optional rand_core traits.
        if rbg256.try_u32().is_err()
            || rbg256.try_u64().is_err()
            || GlobalClathrateRbg.try_u64().is_err()
            || rbg256.try_uniform_u32(0) != Ok(0)
            || rbg256.try_uniform_u32(1) != Ok(0)
            || !matches!(rbg256.try_uniform_u64(19), Ok(v) if v < 19)
            || !matches!(rbg256.try_f32_01(), Ok(v) if (0.0..1.0).contains(&v))
            || !matches!(rbg256.try_f64_01(), Ok(v) if (0.0..1.0).contains(&v))
        {
            return -146;
        }
        let Ok(mut rng256) = ClathrateRng256::new(ClathrateRbgConfig::default()) else {
            return -147;
        };
        let mut rng_buf = [0u8; 24];
        rng256.fill(&mut rng_buf);
        if rng256.uniform_u64(23) >= 23 || !(0.0..1.0).contains(&GlobalClathrateRng.f64_01()) {
            return -148;
        }

        #[cfg(feature = "rand-core")]
        {
            use rand_core::{Rng, TryRng};
            let mut rc_buf = [0u8; 16];
            if GlobalClathrateRbg.try_fill_bytes(&mut rc_buf).is_err()
                || GlobalClathrateRbg.try_next_u64().is_err()
            {
                return -149;
            }
            let mut inf_rng = GlobalClathrateRng;
            inf_rng.fill_bytes(&mut rc_buf);
            let _ = inf_rng.next_u32();
        }

        // C ABI surface, error zeroization, and recovery inside the Wasm module.
        if unsafe {
            clathrate_new(
                CLATHRATE_STRENGTH_256,
                CLATHRATE_LOCK_BEST_EFFORT,
                CLATHRATE_FLAG_NONE,
                ptr::null_mut(),
            )
        } != CLATHRATE_ERR_NULL_PTR
        {
            return -160;
        }

        let mut bad_h: *mut ClathrateHandle = ptr::dangling_mut();
        if unsafe {
            clathrate_new(
                128,
                CLATHRATE_LOCK_BEST_EFFORT,
                CLATHRATE_FLAG_NONE,
                &mut bad_h,
            )
        } != CLATHRATE_ERR_INVALID_ARG
            || !bad_h.is_null()
        {
            return -161;
        }

        bad_h = ptr::dangling_mut();
        if unsafe {
            clathrate_new(
                CLATHRATE_STRENGTH_256,
                CLATHRATE_LOCK_STRICT,
                CLATHRATE_FLAG_NONE,
                &mut bad_h,
            )
        } != CLATHRATE_ERR_PAGE_ALLOC
            || !bad_h.is_null()
        {
            return -162;
        }

        bad_h = ptr::dangling_mut();
        if unsafe {
            clathrate_new(
                CLATHRATE_STRENGTH_256,
                CLATHRATE_LOCK_BEST_EFFORT,
                CLATHRATE_FLAG_STRICT_HYBRID,
                &mut bad_h,
            )
        } != CLATHRATE_ERR_ENTROPY_HEALTH
            || !bad_h.is_null()
        {
            return -163;
        }

        let mut h256: *mut ClathrateHandle = ptr::null_mut();
        let mut h512: *mut ClathrateHandle = ptr::null_mut();
        if unsafe {
            clathrate_new(
                CLATHRATE_STRENGTH_256,
                CLATHRATE_LOCK_BEST_EFFORT,
                CLATHRATE_FLAG_NONE,
                &mut h256,
            )
        } != CLATHRATE_OK
            || h256.is_null()
        {
            return -164;
        }
        if unsafe {
            clathrate_new(
                CLATHRATE_STRENGTH_512,
                CLATHRATE_LOCK_BEST_EFFORT,
                CLATHRATE_FLAG_NONE,
                &mut h512,
            )
        } != CLATHRATE_OK
            || h512.is_null()
        {
            unsafe { clathrate_free(h256) };
            return -165;
        }

        let alpha = b"browser-c-abi";
        for &len in &LENGTH_MATRIX {
            let mut buf = vec![0u8; len.max(1)];
            let ptr_out = if len == 0 {
                ptr::null_mut()
            } else {
                buf.as_mut_ptr()
            };
            if unsafe { clathrate_generate(h256, ptr_out, len, alpha.as_ptr(), alpha.len()) }
                != CLATHRATE_OK
                || unsafe { clathrate_generate(h512, ptr_out, len, ptr::null(), 0) } != CLATHRATE_OK
                || unsafe { clathrate_fill(ptr_out, len) } != CLATHRATE_OK
                || unsafe { clathrate_fill_with_alpha(ptr_out, len, alpha.as_ptr(), alpha.len()) }
                    != CLATHRATE_OK
            {
                unsafe {
                    clathrate_free(h256);
                    clathrate_free(h512);
                }
                return -166;
            }
        }

        let mut c_dirty = [0xABu8; 32];
        if unsafe {
            clathrate_generate(
                h256,
                c_dirty.as_mut_ptr(),
                c_dirty.len(),
                oversized_alpha.as_ptr(),
                oversized_alpha.len(),
            )
        } != CLATHRATE_ERR_ALPHA_TOO_LONG
            || !is_all_zero(&c_dirty)
        {
            unsafe {
                clathrate_free(h256);
                clathrate_free(h512);
            }
            return -167;
        }

        c_dirty.fill(0xAB);
        if unsafe { clathrate_generate(h256, c_dirty.as_mut_ptr(), c_dirty.len(), ptr::null(), 4) }
            != CLATHRATE_ERR_NULL_PTR
            || !is_all_zero(&c_dirty)
        {
            unsafe {
                clathrate_free(h256);
                clathrate_free(h512);
            }
            return -168;
        }

        let mut u32_out = 99u32;
        let mut u64_out = 99u64;
        let mut f64_out = -1.0f64;
        if unsafe { clathrate_uniform_u32(0, &mut u32_out) } != CLATHRATE_ERR_INVALID_ARG
            || u32_out != 0
            || unsafe { clathrate_uniform_u64(0, &mut u64_out) } != CLATHRATE_ERR_INVALID_ARG
            || u64_out != 0
            || unsafe { clathrate_handle_uniform_u64(h256, 0, &mut u64_out) }
                != CLATHRATE_ERR_INVALID_ARG
            || u64_out != 0
        {
            unsafe {
                clathrate_free(h256);
                clathrate_free(h512);
            }
            return -169;
        }

        let mut pr_buf = [0u8; 32];
        if unsafe {
            clathrate_generate_pr(
                h256,
                pr_buf.as_mut_ptr(),
                pr_buf.len(),
                alpha.as_ptr(),
                alpha.len(),
            )
        } != CLATHRATE_OK
            || unsafe { clathrate_handle_reseed(h256, alpha.as_ptr(), alpha.len()) } != CLATHRATE_OK
            || unsafe {
                clathrate_fill_pr(
                    pr_buf.as_mut_ptr(),
                    pr_buf.len(),
                    alpha.as_ptr(),
                    alpha.len(),
                )
            } != CLATHRATE_OK
            || clathrate_reseed() != CLATHRATE_OK
            || unsafe { clathrate_u32(&mut u32_out) } != CLATHRATE_OK
            || unsafe { clathrate_u64(&mut u64_out) } != CLATHRATE_OK
            || unsafe { clathrate_f64_01(&mut f64_out) } != CLATHRATE_OK
            || !(0.0..1.0).contains(&f64_out)
            || unsafe { clathrate_handle_u64(h256, &mut u64_out) } != CLATHRATE_OK
            || unsafe { clathrate_handle_f64_01(h256, &mut f64_out) } != CLATHRATE_OK
            || !(0.0..1.0).contains(&f64_out)
        {
            unsafe {
                clathrate_free(h256);
                clathrate_free(h512);
            }
            return -170;
        }

        let mut oqs_buf = [0u8; 32];
        unsafe {
            clathrate_oqs_randombytes(ptr::null_mut(), 0);
            clathrate_oqs_randombytes(oqs_buf.as_mut_ptr(), 0);
            clathrate_oqs_randombytes(oqs_buf.as_mut_ptr(), oqs_buf.len());
            clathrate_free(h256);
            clathrate_free(h512);
            clathrate_free(ptr::null_mut());
        }

        0
    }

    #[inline]
    const fn quorum_zero_err() -> ClathrateRbgError {
        ClathrateRbgError::Health(HealthError::QuorumNotMet {
            healthy_contributors: 0,
            min_required: 1,
        })
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn clathrate_browser_run_unavailable_webcrypto_suite() -> i32 {
        let mut probe = [0xAAu8; 32];
        if OsPlatform::fill_os_entropy(&mut probe) != Err(SysError::OsEntropyUnavailable) {
            return -201;
        }

        let mut os_src = OsEntropySource::new();
        let mut src_dirty = [0xBBu8; 32];
        if os_src.pull_raw_bytes(&mut src_dirty) != Err(SourceReadError) || !is_all_zero(&src_dirty)
        {
            return -202;
        }

        let Ok(mut monitored) = MonitoredSource::with_standard_health(OsEntropySource::new())
        else {
            return -203;
        };
        if monitored.ensure_healthy()
            != Err(HealthError::SourceReadFailed {
                source_id: "os-csprng",
            })
        {
            return -204;
        }

        if !matches!(
            ClathrateRbg256::new(ClathrateRbgConfig::default()),
            Err(e) if e == quorum_zero_err()
        ) {
            return -205;
        }
        if !matches!(
            ClathrateRbg512::new(ClathrateRbgConfig::default()),
            Err(e) if e == quorum_zero_err()
        ) {
            return -206;
        }

        let Ok(mut lazy256) = ClathrateRbg256::new_lazy(ClathrateRbgConfig::default()) else {
            return -207;
        };
        let mut lazy_dirty = [0xCCu8; 32];
        if lazy256.generate(&mut lazy_dirty, b"lazy-no-crypto") != Err(quorum_zero_err())
            || !is_all_zero(&lazy_dirty)
            || lazy256.reseed_count() != 0
        {
            return -208;
        }

        let mut g_buf = [0u8; 32];
        if global_fill(&mut g_buf) != Err(quorum_zero_err())
            || global_fill_with_alpha(&mut g_buf, b"ctx") != Err(quorum_zero_err())
            || global_fill_pr(&mut g_buf, b"ctx") != Err(quorum_zero_err())
            || global_reseed() != Err(quorum_zero_err())
        {
            return -209;
        }

        // C ABI error propagation and typed output zeroization when WebCrypto is unavailable.
        let mut h: *mut ClathrateHandle = ptr::dangling_mut();
        if unsafe {
            clathrate_new(
                CLATHRATE_STRENGTH_256,
                CLATHRATE_LOCK_BEST_EFFORT,
                CLATHRATE_FLAG_NONE,
                &mut h,
            )
        } != CLATHRATE_ERR_ENTROPY_HEALTH
            || !h.is_null()
        {
            return -210;
        }

        let mut c_buf = [0u8; 32];
        if unsafe { clathrate_fill(c_buf.as_mut_ptr(), c_buf.len()) }
            != CLATHRATE_ERR_ENTROPY_HEALTH
            || unsafe {
                clathrate_fill_with_alpha(c_buf.as_mut_ptr(), c_buf.len(), b"a".as_ptr(), 1)
            } != CLATHRATE_ERR_ENTROPY_HEALTH
            || unsafe { clathrate_fill_pr(c_buf.as_mut_ptr(), c_buf.len(), ptr::null(), 0) }
                != CLATHRATE_ERR_ENTROPY_HEALTH
            || clathrate_reseed() != CLATHRATE_ERR_ENTROPY_HEALTH
        {
            return -211;
        }

        let mut u64_dirty = u64::MAX;
        let mut f64_dirty = 0.75f64;
        if unsafe { clathrate_u64(&mut u64_dirty) } != CLATHRATE_ERR_ENTROPY_HEALTH
            || u64_dirty != 0
            || unsafe { clathrate_f64_01(&mut f64_dirty) } != CLATHRATE_ERR_ENTROPY_HEALTH
            || f64_dirty != 0.0
        {
            return -212;
        }

        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn clathrate_browser_mid_fault_init() -> i32 {
        let cfg = ClathrateRbgConfig {
            max_calls_between_reseeds: 2,
            ..Default::default()
        };
        let Ok(mut rbg256) = ClathrateRbg256::new(cfg) else {
            return -301;
        };
        if !guarded_fill_ok(32, |dst| rbg256.generate(dst, b"mid-call-1"))
            || rbg256.reseed_count() != 1
        {
            return -302;
        }

        let mut h: *mut ClathrateHandle = ptr::null_mut();
        if unsafe {
            clathrate_new(
                CLATHRATE_STRENGTH_256,
                CLATHRATE_LOCK_BEST_EFFORT,
                CLATHRATE_FLAG_NONE,
                &mut h,
            )
        } != CLATHRATE_OK
            || h.is_null()
        {
            return -303;
        }

        let Ok(mut slot) = MID_FAULT_SESSION.lock() else {
            unsafe { clathrate_free(h) };
            return -304;
        };
        if let Some(prev) = slot.take() {
            unsafe { clathrate_free(prev.c_handle as *mut ClathrateHandle) };
        }
        *slot = Some(MidFaultSession {
            rbg256,
            c_handle: h as usize,
        });
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn clathrate_browser_mid_fault_verify_degraded() -> i32 {
        let Ok(mut slot) = MID_FAULT_SESSION.lock() else {
            return -310;
        };
        let Some(sess) = slot.as_mut() else {
            return -311;
        };

        // Explicit reseed and prediction-resistant generate must fail closed while WebCrypto throws.
        if sess.rbg256.reseed_with_alpha(b"mid-reseed") != Err(quorum_zero_err())
            || sess.rbg256.reseed_count() != 1
        {
            return -312;
        }
        let mut pr_dirty = [0xEEu8; 32];
        if sess.rbg256.generate_pr(&mut pr_dirty, b"mid-pr") != Err(quorum_zero_err())
            || !is_all_zero(&pr_dirty)
            || sess.rbg256.reseed_count() != 1
        {
            return -313;
        }

        // Consume call 2 of 2 (no reseed needed), then call 3 hits max_calls_between_reseeds=2
        // and must fail closed + zeroize when WebCrypto throws during auto-reseed.
        if !guarded_fill_ok(32, |dst| sess.rbg256.generate(dst, b"mid-call-2"))
            || sess.rbg256.reseed_count() != 1
        {
            return -314;
        }
        let mut auto_dirty = [0xFFu8; 32];
        if sess.rbg256.generate(&mut auto_dirty, b"mid-call-3") != Err(quorum_zero_err())
            || !is_all_zero(&auto_dirty)
            || sess.rbg256.reseed_count() != 1
        {
            return -315;
        }

        // C handle explicit reseed and generate_pr must fail closed and zeroize output.
        let h = sess.c_handle as *mut ClathrateHandle;
        if unsafe { clathrate_handle_reseed(h, b"c-mid".as_ptr(), 5) }
            != CLATHRATE_ERR_ENTROPY_HEALTH
        {
            return -316;
        }
        let mut c_pr_dirty = [0xAAu8; 32];
        if unsafe {
            clathrate_generate_pr(
                h,
                c_pr_dirty.as_mut_ptr(),
                c_pr_dirty.len(),
                b"c-pr".as_ptr(),
                4,
            )
        } != CLATHRATE_ERR_ENTROPY_HEALTH
            || !is_all_zero(&c_pr_dirty)
        {
            return -317;
        }

        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn clathrate_browser_mid_fault_verify_recovered() -> i32 {
        let Ok(mut slot) = MID_FAULT_SESSION.lock() else {
            return -320;
        };
        let Some(mut sess) = slot.take() else {
            return -321;
        };
        let h = sess.c_handle as *mut ClathrateHandle;

        // Once WebCrypto stops throwing, auto-reseed (`1 -> 2`), `generate_pr` (`2 -> 3`),
        // and C handle generation all recover cleanly.
        let ok_rust = guarded_fill_ok(32, |dst| sess.rbg256.generate(dst, b"recovered-auto"))
            && sess.rbg256.reseed_count() == 2
            && guarded_fill_ok(32, |dst| sess.rbg256.generate_pr(dst, b"recovered-pr"))
            && sess.rbg256.reseed_count() == 3;

        let mut c_buf = [0u8; 32];
        let ok_c = unsafe {
            clathrate_generate_pr(h, c_buf.as_mut_ptr(), c_buf.len(), b"c-rec".as_ptr(), 5)
                == CLATHRATE_OK
                && clathrate_generate(h, c_buf.as_mut_ptr(), c_buf.len(), ptr::null(), 0)
                    == CLATHRATE_OK
        };
        unsafe { clathrate_free(h) };

        if !ok_rust {
            return -322;
        }
        if !ok_c {
            return -323;
        }
        0
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn host_browser_wasm_token_invariant() {
    use clathrate::sys::{OsPlatform, PlatformHooks};
    assert_eq!(
        OsPlatform::execution_context_token(),
        OsPlatform::execution_context_token()
    );
}

#[cfg(all(unix, not(miri)))]
#[test]
fn browser_wasm_runner_verifier_regressions() {
    if std::env::var("CLATHRATE_SKIP_EXTERNAL_PYTHON_BROWSER_WASM").as_deref() == Ok("1") {
        eprintln!(
            "EXPLICITLY SKIPPED browser_wasm_runner_verifier_regressions \
             because CLATHRATE_SKIP_EXTERNAL_PYTHON_BROWSER_WASM=1 was set"
        );
        return;
    }

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let runner_py = repo_root.join("tools").join("browser_wasm_runner.py");
    let out = std::process::Command::new("python3")
        .args([
            "-BOO",
            runner_py.to_str().expect("runner path"),
            "--self-test",
        ])
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "failed to invoke `python3 -BOO` for browser WASM runner self-tests \
                 (install python3 or set CLATHRATE_SKIP_EXTERNAL_PYTHON_BROWSER_WASM=1): {e}"
            )
        });
    assert!(
        out.status.success(),
        "browser_wasm_runner.py --self-test failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
