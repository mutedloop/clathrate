// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

//! `clathrate-ffi`: Universal C ABI (`cdylib` / `staticlib`), fail-closed `liboqs`
//! callback, and ergonomic Rust `rand_core 0.10` facade for `clathrate`.

use core::ptr;
use core::slice;
use core::sync::atomic::{Ordering, compiler_fence};
use std::panic::{AssertUnwindSafe, catch_unwind};

pub use clathrate_core as core_rbg;
pub use clathrate_sys as sys;

pub use clathrate_sys::{
    ClathrateRbg256, ClathrateRbg512, ClathrateRbgConfig, ClathrateRbgError, ClathrateRng,
    ClathrateRng256, ClathrateRng512, CpuHwRngSource, CpuJitterSource, FallibleByteSource,
    GlobalClathrateRbg, GlobalClathrateRng, LockPolicy, OsEntropySource, PageProtectionStatus,
    QuorumPolicy, RbgRngExt, global_fill, global_fill_pr, global_fill_with_alpha, global_reseed,
};

use clathrate_core::XdrbgError;

// ============================================================================
// STABLE EXTERN "C" ABI
// ============================================================================

pub const CLATHRATE_OK: i32 = 0;
pub const CLATHRATE_ERR_NULL_PTR: i32 = -1;
pub const CLATHRATE_ERR_INVALID_ARG: i32 = -2;
pub const CLATHRATE_ERR_ALPHA_TOO_LONG: i32 = -3;
pub const CLATHRATE_ERR_PAGE_ALLOC: i32 = -4;
pub const CLATHRATE_ERR_ENTROPY_HEALTH: i32 = -5;
pub const CLATHRATE_ERR_DRBG_STATE: i32 = -6;
pub const CLATHRATE_ERR_POISONED: i32 = -7;
pub const CLATHRATE_ERR_PANIC: i32 = -8;

pub const CLATHRATE_STRENGTH_256: u32 = 256;
pub const CLATHRATE_STRENGTH_512: u32 = 512;

pub const CLATHRATE_LOCK_BEST_EFFORT: u32 = 0;
pub const CLATHRATE_LOCK_STRICT: u32 = 1;

pub const CLATHRATE_FLAG_NONE: u32 = 0;
pub const CLATHRATE_FLAG_STRICT_HYBRID: u32 = 1 << 0;

const KNOWN_FLAGS_MASK: u32 = CLATHRATE_FLAG_STRICT_HYBRID;

enum EngineVariant {
    V256(ClathrateRbg256),
    V512(ClathrateRbg512),
}

/// Opaque C handle owning an isolated `ClathrateRbg256` or `ClathrateRbg512` instance.
pub struct ClathrateHandle {
    inner: EngineVariant,
}

#[inline]
fn map_rbg_error(err: ClathrateRbgError) -> i32 {
    match err {
        ClathrateRbgError::Page(_) => CLATHRATE_ERR_PAGE_ALLOC,
        ClathrateRbgError::Health(_) | ClathrateRbgError::TooManyCustomSources { .. } => {
            CLATHRATE_ERR_ENTROPY_HEALTH
        }
        ClathrateRbgError::Drbg(XdrbgError::AlphaTooLong { .. }) => CLATHRATE_ERR_ALPHA_TOO_LONG,
        ClathrateRbgError::Drbg(_) => CLATHRATE_ERR_DRBG_STATE,
        ClathrateRbgError::GlobalPoolPoisoned => CLATHRATE_ERR_POISONED,
    }
}

#[inline]
unsafe fn raw_mut_slice<'a>(ptr: *mut u8, len: usize) -> Result<&'a mut [u8], i32> {
    if len == 0 {
        Ok(&mut [])
    } else if ptr.is_null() {
        Err(CLATHRATE_ERR_NULL_PTR)
    } else {
        Ok(unsafe { slice::from_raw_parts_mut(ptr, len) })
    }
}

#[inline]
unsafe fn raw_const_slice<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        Ok(&[])
    } else if ptr.is_null() {
        Err(CLATHRATE_ERR_NULL_PTR)
    } else {
        Ok(unsafe { slice::from_raw_parts(ptr, len) })
    }
}

#[inline(never)]
unsafe fn volatile_zeroize_raw(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        for i in 0..len {
            unsafe {
                ptr::write_volatile(ptr.add(i), 0u8);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Fills `buf[0..len)` using the process-wide 4-shard `ClathrateRbg256` pool.
///
/// # Safety
/// If `len > 0`, `buf` must point to at least `len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_fill(buf: *mut u8, len: usize) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let dst = unsafe { raw_mut_slice(buf, len) }?;
        global_fill(dst)
            .map(|()| CLATHRATE_OK)
            .map_err(map_rbg_error)
    }));
    match res {
        Ok(Ok(code)) => code,
        Ok(Err(code)) => code,
        Err(_) => {
            unsafe { volatile_zeroize_raw(buf, len) };
            CLATHRATE_ERR_PANIC
        }
    }
}

/// Fills `buf[0..len)` from the global pool with explicit `alpha[0..alpha_len)` (`<= 84` B).
///
/// # Safety
/// If `len > 0`, `buf` must point to `len` writable bytes.
/// If `alpha_len > 0`, `alpha` must point to `alpha_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_fill_with_alpha(
    buf: *mut u8,
    len: usize,
    alpha: *const u8,
    alpha_len: usize,
) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let dst = unsafe { raw_mut_slice(buf, len) }?;
        let add = match unsafe { raw_const_slice(alpha, alpha_len) } {
            Ok(s) => s,
            Err(e) => {
                unsafe { volatile_zeroize_raw(buf, len) };
                return Err(e);
            }
        };
        global_fill_with_alpha(dst, add)
            .map(|()| CLATHRATE_OK)
            .map_err(map_rbg_error)
    }));
    match res {
        Ok(Ok(code)) => code,
        Ok(Err(code)) => code,
        Err(_) => {
            unsafe { volatile_zeroize_raw(buf, len) };
            CLATHRATE_ERR_PANIC
        }
    }
}

/// SP 800-90C `RBG2` prediction-resistant fill from the global pool.
///
/// # Safety
/// Same pointer requirements as [`clathrate_fill_with_alpha`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_fill_pr(
    buf: *mut u8,
    len: usize,
    alpha: *const u8,
    alpha_len: usize,
) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let dst = unsafe { raw_mut_slice(buf, len) }?;
        let add = match unsafe { raw_const_slice(alpha, alpha_len) } {
            Ok(s) => s,
            Err(e) => {
                unsafe { volatile_zeroize_raw(buf, len) };
                return Err(e);
            }
        };
        global_fill_pr(dst, add)
            .map(|()| CLATHRATE_OK)
            .map_err(map_rbg_error)
    }));
    match res {
        Ok(Ok(code)) => code,
        Ok(Err(code)) => code,
        Err(_) => {
            unsafe { volatile_zeroize_raw(buf, len) };
            CLATHRATE_ERR_PANIC
        }
    }
}

/// Forces an immediate SP 800-90B conditioned reseed on the global pool.
#[unsafe(no_mangle)]
pub extern "C" fn clathrate_reseed() -> i32 {
    match catch_unwind(|| {
        global_reseed()
            .map(|()| CLATHRATE_OK)
            .map_err(map_rbg_error)
    }) {
        Ok(Ok(code)) => code,
        Ok(Err(code)) => code,
        Err(_) => CLATHRATE_ERR_PANIC,
    }
}

/// Allocates and instantiates an isolated `ClathrateHandle` (`256` or `512` bits).
///
/// # Safety
/// `out_handle` must be a valid, aligned, non-null writable pointer to `*mut ClathrateHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_new(
    strength_bits: u32,
    lock_policy: u32,
    flags: u32,
    out_handle: *mut *mut ClathrateHandle,
) -> i32 {
    if out_handle.is_null() {
        return CLATHRATE_ERR_NULL_PTR;
    }
    unsafe {
        *out_handle = ptr::null_mut();
    }

    let res = catch_unwind(AssertUnwindSafe(|| {
        if (flags & !KNOWN_FLAGS_MASK) != 0 {
            return Err(CLATHRATE_ERR_INVALID_ARG);
        }
        let policy = match lock_policy {
            CLATHRATE_LOCK_BEST_EFFORT => LockPolicy::BestEffort,
            CLATHRATE_LOCK_STRICT => LockPolicy::Strict,
            _ => return Err(CLATHRATE_ERR_INVALID_ARG),
        };

        let mut cfg = if (flags & CLATHRATE_FLAG_STRICT_HYBRID) != 0 {
            ClathrateRbgConfig::strict_hybrid()
        } else {
            ClathrateRbgConfig::default()
        };
        cfg.lock_policy = policy;

        let inner = match strength_bits {
            CLATHRATE_STRENGTH_256 => {
                EngineVariant::V256(ClathrateRbg256::new(cfg).map_err(map_rbg_error)?)
            }
            CLATHRATE_STRENGTH_512 => {
                EngineVariant::V512(ClathrateRbg512::new(cfg).map_err(map_rbg_error)?)
            }
            _ => return Err(CLATHRATE_ERR_INVALID_ARG),
        };

        let boxed = Box::new(ClathrateHandle { inner });
        unsafe {
            *out_handle = Box::into_raw(boxed);
        }
        Ok(CLATHRATE_OK)
    }));

    match res {
        Ok(Ok(code)) => code,
        Ok(Err(code)) => code,
        Err(_) => CLATHRATE_ERR_PANIC,
    }
}

/// Generates `buf[0..len)` from `handle` with optional `alpha[0..alpha_len)`.
///
/// # Safety
/// `handle` must be a valid non-null pointer returned by [`clathrate_new`] and not concurrently
/// aliased. `buf` and `alpha` must be valid for `len` and `alpha_len` bytes respectively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_generate(
    handle: *mut ClathrateHandle,
    buf: *mut u8,
    len: usize,
    alpha: *const u8,
    alpha_len: usize,
) -> i32 {
    if handle.is_null() {
        unsafe { volatile_zeroize_raw(buf, len) };
        return CLATHRATE_ERR_NULL_PTR;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let dst = unsafe { raw_mut_slice(buf, len) }?;
        let add = match unsafe { raw_const_slice(alpha, alpha_len) } {
            Ok(s) => s,
            Err(e) => {
                unsafe { volatile_zeroize_raw(buf, len) };
                return Err(e);
            }
        };
        let h = unsafe { &mut *handle };
        let op = match &mut h.inner {
            EngineVariant::V256(rbg) => rbg.generate(dst, add),
            EngineVariant::V512(rbg) => rbg.generate(dst, add),
        };
        op.map(|()| CLATHRATE_OK).map_err(map_rbg_error)
    }));

    match res {
        Ok(Ok(code)) => code,
        Ok(Err(code)) => code,
        Err(_) => {
            unsafe { volatile_zeroize_raw(buf, len) };
            CLATHRATE_ERR_PANIC
        }
    }
}

/// Prediction-resistant generate on `handle`: reseeds from live entropy sources before output.
///
/// # Safety
/// Same pointer requirements as [`clathrate_generate`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_generate_pr(
    handle: *mut ClathrateHandle,
    buf: *mut u8,
    len: usize,
    alpha: *const u8,
    alpha_len: usize,
) -> i32 {
    if handle.is_null() {
        unsafe { volatile_zeroize_raw(buf, len) };
        return CLATHRATE_ERR_NULL_PTR;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let dst = unsafe { raw_mut_slice(buf, len) }?;
        let add = match unsafe { raw_const_slice(alpha, alpha_len) } {
            Ok(s) => s,
            Err(e) => {
                unsafe { volatile_zeroize_raw(buf, len) };
                return Err(e);
            }
        };
        let h = unsafe { &mut *handle };
        let op = match &mut h.inner {
            EngineVariant::V256(rbg) => rbg.generate_pr(dst, add),
            EngineVariant::V512(rbg) => rbg.generate_pr(dst, add),
        };
        op.map(|()| CLATHRATE_OK).map_err(map_rbg_error)
    }));

    match res {
        Ok(Ok(code)) => code,
        Ok(Err(code)) => code,
        Err(_) => {
            unsafe { volatile_zeroize_raw(buf, len) };
            CLATHRATE_ERR_PANIC
        }
    }
}

/// Forces an immediate SP 800-90B conditioned reseed on `handle`.
///
/// # Safety
/// `handle` must be a valid non-null pointer returned by [`clathrate_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_handle_reseed(
    handle: *mut ClathrateHandle,
    alpha: *const u8,
    alpha_len: usize,
) -> i32 {
    if handle.is_null() {
        return CLATHRATE_ERR_NULL_PTR;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let add = unsafe { raw_const_slice(alpha, alpha_len) }?;
        let h = unsafe { &mut *handle };
        let op = match &mut h.inner {
            EngineVariant::V256(rbg) => rbg.reseed_with_alpha(add),
            EngineVariant::V512(rbg) => rbg.reseed_with_alpha(add),
        };
        op.map(|_| CLATHRATE_OK).map_err(map_rbg_error)
    }));

    match res {
        Ok(Ok(code)) => code,
        Ok(Err(code)) => code,
        Err(_) => CLATHRATE_ERR_PANIC,
    }
}

/// Zeroizes, unlocks, and frees `handle`. Safe no-op if `handle` is null.
///
/// # Safety
/// `handle` must be either null or a pointer previously returned by [`clathrate_new`]
/// that has not yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_free(handle: *mut ClathrateHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        drop(Box::from_raw(handle));
    }));
}

/// Fail-closed callback matching `liboqs`'s `OQS_randombytes_custom_algorithm`
/// (`void (*)(uint8_t *random_array, size_t bytes_to_read)`).
///
/// Aborts the process immediately on null pointer (when `bytes_to_read > 0`),
/// panic, or unrecoverable entropy/health failure so PQC key generation buffers
/// can never proceed with uninitialized or degraded randomness.
///
/// # Safety
/// If `bytes_to_read > 0`, `random_array` must point to `bytes_to_read` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_oqs_randombytes(random_array: *mut u8, bytes_to_read: usize) {
    if bytes_to_read == 0 {
        return;
    }
    if random_array.is_null() {
        std::process::abort();
    }

    let status = unsafe { clathrate_fill(random_array, bytes_to_read) };
    if status != CLATHRATE_OK {
        unsafe { volatile_zeroize_raw(random_array, bytes_to_read) };
        std::process::abort();
    }
}

// ============================================================================
// TYPED & UNBIASED C RNG INTERFACE (CHECKED + DIRECT-RETURN ARC4RANDOM-STYLE)
// ============================================================================

/// Writes a random `uint32_t` to `*out` from the global pool.
///
/// # Safety
/// `out` must be a valid, aligned, non-null writable pointer to `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_u32(out: *mut u32) -> i32 {
    if out.is_null() {
        return CLATHRATE_ERR_NULL_PTR;
    }
    match catch_unwind(AssertUnwindSafe(|| GlobalClathrateRbg.try_u32())) {
        Ok(Ok(val)) => {
            unsafe { *out = val };
            CLATHRATE_OK
        }
        Ok(Err(e)) => {
            unsafe { ptr::write_volatile(out, 0) };
            map_rbg_error(e)
        }
        Err(_) => {
            unsafe { ptr::write_volatile(out, 0) };
            CLATHRATE_ERR_PANIC
        }
    }
}

/// Writes a random `uint64_t` to `*out` from the global pool.
///
/// # Safety
/// `out` must be a valid, aligned, non-null writable pointer to `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_u64(out: *mut u64) -> i32 {
    if out.is_null() {
        return CLATHRATE_ERR_NULL_PTR;
    }
    match catch_unwind(AssertUnwindSafe(|| GlobalClathrateRbg.try_u64())) {
        Ok(Ok(val)) => {
            unsafe { *out = val };
            CLATHRATE_OK
        }
        Ok(Err(e)) => {
            unsafe { ptr::write_volatile(out, 0) };
            map_rbg_error(e)
        }
        Err(_) => {
            unsafe { ptr::write_volatile(out, 0) };
            CLATHRATE_ERR_PANIC
        }
    }
}

/// Writes an unbiased random `uint32_t` in `[0, upper_bound)` to `*out`.
/// Returns `CLATHRATE_ERR_INVALID_ARG` if `upper_bound == 0`.
///
/// # Safety
/// `out` must be a valid, aligned, non-null writable pointer to `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_uniform_u32(upper_bound: u32, out: *mut u32) -> i32 {
    if out.is_null() {
        return CLATHRATE_ERR_NULL_PTR;
    }
    if upper_bound == 0 {
        unsafe { ptr::write_volatile(out, 0) };
        return CLATHRATE_ERR_INVALID_ARG;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        GlobalClathrateRbg.try_uniform_u32(upper_bound)
    })) {
        Ok(Ok(val)) => {
            unsafe { *out = val };
            CLATHRATE_OK
        }
        Ok(Err(e)) => {
            unsafe { ptr::write_volatile(out, 0) };
            map_rbg_error(e)
        }
        Err(_) => {
            unsafe { ptr::write_volatile(out, 0) };
            CLATHRATE_ERR_PANIC
        }
    }
}

/// Writes an unbiased random `uint64_t` in `[0, upper_bound)` to `*out`.
/// Returns `CLATHRATE_ERR_INVALID_ARG` if `upper_bound == 0`.
///
/// # Safety
/// `out` must be a valid, aligned, non-null writable pointer to `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_uniform_u64(upper_bound: u64, out: *mut u64) -> i32 {
    if out.is_null() {
        return CLATHRATE_ERR_NULL_PTR;
    }
    if upper_bound == 0 {
        unsafe { ptr::write_volatile(out, 0) };
        return CLATHRATE_ERR_INVALID_ARG;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        GlobalClathrateRbg.try_uniform_u64(upper_bound)
    })) {
        Ok(Ok(val)) => {
            unsafe { *out = val };
            CLATHRATE_OK
        }
        Ok(Err(e)) => {
            unsafe { ptr::write_volatile(out, 0) };
            map_rbg_error(e)
        }
        Err(_) => {
            unsafe { ptr::write_volatile(out, 0) };
            CLATHRATE_ERR_PANIC
        }
    }
}

/// Writes a uniform 53-bit IEEE-754 `double` in `[0.0, 1.0)` to `*out`.
///
/// # Safety
/// `out` must be a valid, aligned, non-null writable pointer to `f64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_f64_01(out: *mut f64) -> i32 {
    if out.is_null() {
        return CLATHRATE_ERR_NULL_PTR;
    }
    match catch_unwind(AssertUnwindSafe(|| GlobalClathrateRbg.try_f64_01())) {
        Ok(Ok(val)) => {
            unsafe { *out = val };
            CLATHRATE_OK
        }
        Ok(Err(e)) => {
            unsafe { ptr::write_volatile(out, 0.0) };
            map_rbg_error(e)
        }
        Err(_) => {
            unsafe { ptr::write_volatile(out, 0.0) };
            CLATHRATE_ERR_PANIC
        }
    }
}

/// Writes a random `uint64_t` from `handle` to `*out`.
///
/// # Safety
/// `handle` and `out` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_handle_u64(handle: *mut ClathrateHandle, out: *mut u64) -> i32 {
    if out.is_null() {
        return CLATHRATE_ERR_NULL_PTR;
    }
    if handle.is_null() {
        unsafe { ptr::write_volatile(out, 0) };
        return CLATHRATE_ERR_NULL_PTR;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &mut *handle };
        match &mut h.inner {
            EngineVariant::V256(rbg) => rbg.try_u64(),
            EngineVariant::V512(rbg) => rbg.try_u64(),
        }
    }));
    match res {
        Ok(Ok(val)) => {
            unsafe { *out = val };
            CLATHRATE_OK
        }
        Ok(Err(e)) => {
            unsafe { ptr::write_volatile(out, 0) };
            map_rbg_error(e)
        }
        Err(_) => {
            unsafe { ptr::write_volatile(out, 0) };
            CLATHRATE_ERR_PANIC
        }
    }
}

/// Writes an unbiased `uint64_t` in `[0, upper_bound)` from `handle` to `*out`.
/// Returns `CLATHRATE_ERR_INVALID_ARG` if `upper_bound == 0`.
///
/// # Safety
/// `handle` and `out` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_handle_uniform_u64(
    handle: *mut ClathrateHandle,
    upper_bound: u64,
    out: *mut u64,
) -> i32 {
    if out.is_null() {
        return CLATHRATE_ERR_NULL_PTR;
    }
    if handle.is_null() {
        unsafe { ptr::write_volatile(out, 0) };
        return CLATHRATE_ERR_NULL_PTR;
    }
    if upper_bound == 0 {
        unsafe { ptr::write_volatile(out, 0) };
        return CLATHRATE_ERR_INVALID_ARG;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &mut *handle };
        match &mut h.inner {
            EngineVariant::V256(rbg) => rbg.try_uniform_u64(upper_bound),
            EngineVariant::V512(rbg) => rbg.try_uniform_u64(upper_bound),
        }
    }));
    match res {
        Ok(Ok(val)) => {
            unsafe { *out = val };
            CLATHRATE_OK
        }
        Ok(Err(e)) => {
            unsafe { ptr::write_volatile(out, 0) };
            map_rbg_error(e)
        }
        Err(_) => {
            unsafe { ptr::write_volatile(out, 0) };
            CLATHRATE_ERR_PANIC
        }
    }
}

/// Writes a uniform 53-bit `double` in `[0.0, 1.0)` from `handle` to `*out`.
///
/// # Safety
/// `handle` and `out` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clathrate_handle_f64_01(
    handle: *mut ClathrateHandle,
    out: *mut f64,
) -> i32 {
    if out.is_null() {
        return CLATHRATE_ERR_NULL_PTR;
    }
    if handle.is_null() {
        unsafe { ptr::write_volatile(out, 0.0) };
        return CLATHRATE_ERR_NULL_PTR;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &mut *handle };
        match &mut h.inner {
            EngineVariant::V256(rbg) => rbg.try_f64_01(),
            EngineVariant::V512(rbg) => rbg.try_f64_01(),
        }
    }));
    match res {
        Ok(Ok(val)) => {
            unsafe { *out = val };
            CLATHRATE_OK
        }
        Ok(Err(e)) => {
            unsafe { ptr::write_volatile(out, 0.0) };
            map_rbg_error(e)
        }
        Err(_) => {
            unsafe { ptr::write_volatile(out, 0.0) };
            CLATHRATE_ERR_PANIC
        }
    }
}

/// Fail-closed `arc4random()`-style `uint32_t` generator (aborts on unrecoverable health failure).
#[unsafe(no_mangle)]
pub extern "C" fn clathrate_rng_u32() -> u32 {
    let mut out = 0u32;
    if unsafe { clathrate_u32(&mut out) } != CLATHRATE_OK {
        std::process::abort();
    }
    out
}

/// Fail-closed `uint64_t` generator (aborts on unrecoverable health failure).
#[unsafe(no_mangle)]
pub extern "C" fn clathrate_rng_u64() -> u64 {
    let mut out = 0u64;
    if unsafe { clathrate_u64(&mut out) } != CLATHRATE_OK {
        std::process::abort();
    }
    out
}

/// Fail-closed `arc4random_uniform()` drop-in returning an unbiased `uint32_t` in `[0, upper_bound)`
/// (`0` if `upper_bound < 2`; aborts on unrecoverable health failure).
#[unsafe(no_mangle)]
pub extern "C" fn clathrate_rng_uniform_u32(upper_bound: u32) -> u32 {
    if upper_bound < 2 {
        return 0;
    }
    let mut out = 0u32;
    if unsafe { clathrate_uniform_u32(upper_bound, &mut out) } != CLATHRATE_OK {
        std::process::abort();
    }
    out
}

/// Fail-closed 64-bit `arc4random_uniform` returning an unbiased `uint64_t` in `[0, upper_bound)`
/// (`0` if `upper_bound < 2`; aborts on unrecoverable health failure).
#[unsafe(no_mangle)]
pub extern "C" fn clathrate_rng_uniform_u64(upper_bound: u64) -> u64 {
    if upper_bound < 2 {
        return 0;
    }
    let mut out = 0u64;
    if unsafe { clathrate_uniform_u64(upper_bound, &mut out) } != CLATHRATE_OK {
        std::process::abort();
    }
    out
}

/// Fail-closed uniform 53-bit `double` in `[0.0, 1.0)` (aborts on unrecoverable health failure).
#[unsafe(no_mangle)]
pub extern "C" fn clathrate_rng_f64_01() -> f64 {
    let mut out = 0.0f64;
    if unsafe { clathrate_f64_01(&mut out) } != CLATHRATE_OK {
        std::process::abort();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_global_and_handle_lifecycle_and_null_guards() {
        // Zero-length fill with NULL pointer is valid in C
        assert_eq!(unsafe { clathrate_fill(ptr::null_mut(), 0) }, CLATHRATE_OK);

        // Non-zero length with NULL pointer fails cleanly
        assert_eq!(
            unsafe { clathrate_fill(ptr::null_mut(), 32) },
            CLATHRATE_ERR_NULL_PTR
        );

        let mut buf = [0u8; 64];
        assert_eq!(
            unsafe { clathrate_fill(buf.as_mut_ptr(), buf.len()) },
            CLATHRATE_OK
        );
        assert_ne!(buf, [0u8; 64]);

        // Alpha > 84 bytes rejected and destination wiped
        assert_eq!(
            unsafe {
                clathrate_fill_with_alpha(buf.as_mut_ptr(), buf.len(), [0x11u8; 85].as_ptr(), 85)
            },
            CLATHRATE_ERR_ALPHA_TOO_LONG
        );
        assert_eq!(buf, [0u8; 64]);

        // Prediction-resistant fill
        let alpha = b"fips-203-ml-kem-1024";
        assert_eq!(
            unsafe { clathrate_fill_pr(buf.as_mut_ptr(), buf.len(), alpha.as_ptr(), alpha.len()) },
            CLATHRATE_OK
        );
        assert_ne!(buf, [0u8; 64]);

        // Explicit XDRBG-512 handle
        let mut handle: *mut ClathrateHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                clathrate_new(
                    CLATHRATE_STRENGTH_512,
                    CLATHRATE_LOCK_BEST_EFFORT,
                    CLATHRATE_FLAG_NONE,
                    &mut handle,
                )
            },
            CLATHRATE_OK
        );
        assert!(!handle.is_null());

        let mut out512 = [0u8; 128];
        assert_eq!(
            unsafe {
                clathrate_generate_pr(
                    handle,
                    out512.as_mut_ptr(),
                    out512.len(),
                    alpha.as_ptr(),
                    alpha.len(),
                )
            },
            CLATHRATE_OK
        );
        assert_ne!(out512, [0u8; 128]);

        assert_eq!(
            unsafe { clathrate_handle_reseed(handle, ptr::null(), 0) },
            CLATHRATE_OK
        );
        unsafe { clathrate_free(handle) };
        unsafe { clathrate_free(ptr::null_mut()) };

        // liboqs callback smoke check
        let mut oqs_buf = [0u8; 48];
        unsafe { clathrate_oqs_randombytes(ptr::null_mut(), 0) };
        unsafe { clathrate_oqs_randombytes(oqs_buf.as_mut_ptr(), oqs_buf.len()) };
        assert_ne!(oqs_buf, [0u8; 48]);
    }

    #[cfg(feature = "rand-core")]
    #[test]
    fn global_clathrate_rbg_and_infallible_rng_implement_rand_core_traits() {
        use rand_core::{CryptoRng, Rng, TryCryptoRng, TryRng};

        fn draw_try_key<R: TryCryptoRng>(rng: &mut R) -> [u8; 32] {
            let mut key = [0u8; 32];
            rng.try_fill_bytes(&mut key).unwrap();
            let _ = rng.try_next_u64().unwrap();
            key
        }

        fn draw_infallible_key<R: Rng + CryptoRng>(rng: &mut R) -> [u8; 32] {
            let mut key = [0u8; 32];
            rng.fill_bytes(&mut key);
            let _ = rng.next_u64();
            key
        }

        let k1 = draw_try_key(&mut GlobalClathrateRbg);
        let k2 = draw_infallible_key(&mut GlobalClathrateRng);
        assert_ne!(k1, k2);
        let _ = GlobalClathrateRbg.try_next_u32().unwrap();

        // Direct ergonomic RNG helpers
        assert!(GlobalClathrateRng.uniform_u64(7) < 7);
        let p = GlobalClathrateRng.f64_01();
        assert!((0.0..1.0).contains(&p));
        let pf = GlobalClathrateRng.f32_01();
        assert!((0.0..1.0).contains(&pf));

        let mut items = [1u32, 2, 3, 4, 5, 6, 7, 8];
        GlobalClathrateRng.shuffle(&mut items);
        items.sort_unstable();
        assert_eq!(items, [1, 2, 3, 4, 5, 6, 7, 8]);

        let mut rng512 = ClathrateRng512::new(ClathrateRbgConfig::default()).unwrap();
        let k3 = draw_infallible_key(&mut rng512);
        assert_ne!(k2, k3);
    }

    #[test]
    fn ffi_boundary_validation_and_error_zeroization_without_os_calls() {
        // Exercises raw pointer/slice checks, `volatile_zeroize_raw`, `catch_unwind`, and
        // `clathrate_new` argument validation without invoking OS syscalls (Miri-compatible).
        assert_eq!(
            unsafe { clathrate_fill(ptr::null_mut(), 16) },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(
            unsafe { clathrate_fill_with_alpha(ptr::null_mut(), 16, ptr::null(), 0) },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(
            unsafe { clathrate_fill_pr(ptr::null_mut(), 16, ptr::null(), 0) },
            CLATHRATE_ERR_NULL_PTR
        );

        let mut dirty = [0xCCu8; 24];
        assert_eq!(
            unsafe { clathrate_fill_with_alpha(dirty.as_mut_ptr(), dirty.len(), ptr::null(), 1) },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(dirty, [0u8; 24]);

        dirty.fill(0xCC);
        assert_eq!(
            unsafe { clathrate_fill_pr(dirty.as_mut_ptr(), dirty.len(), ptr::null(), 1) },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(dirty, [0u8; 24]);

        dirty.fill(0xCC);
        assert_eq!(
            unsafe {
                clathrate_generate(
                    ptr::null_mut(),
                    dirty.as_mut_ptr(),
                    dirty.len(),
                    ptr::null(),
                    0,
                )
            },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(dirty, [0u8; 24]);

        dirty.fill(0xCC);
        assert_eq!(
            unsafe {
                clathrate_generate_pr(
                    ptr::null_mut(),
                    dirty.as_mut_ptr(),
                    dirty.len(),
                    ptr::null(),
                    0,
                )
            },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(dirty, [0u8; 24]);

        assert_eq!(
            unsafe { clathrate_handle_reseed(ptr::null_mut(), ptr::null(), 0) },
            CLATHRATE_ERR_NULL_PTR
        );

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
        for &(s, lp, fl) in &[
            (128u32, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE),
            (CLATHRATE_STRENGTH_256, 7, CLATHRATE_FLAG_NONE),
            (CLATHRATE_STRENGTH_512, CLATHRATE_LOCK_STRICT, 0x02),
        ] {
            let mut out_h = ptr::dangling_mut::<ClathrateHandle>();
            assert_eq!(
                unsafe { clathrate_new(s, lp, fl, &mut out_h) },
                CLATHRATE_ERR_INVALID_ARG
            );
            assert!(out_h.is_null());
        }

        let mut u32_val = 0x1234_5678u32;
        assert_eq!(
            unsafe { clathrate_uniform_u32(0, &mut u32_val) },
            CLATHRATE_ERR_INVALID_ARG
        );
        assert_eq!(u32_val, 0);

        let mut u64_val = 0x1234_5678_9ABC_DEF0u64;
        assert_eq!(
            unsafe { clathrate_uniform_u64(0, &mut u64_val) },
            CLATHRATE_ERR_INVALID_ARG
        );
        assert_eq!(u64_val, 0);

        u64_val = 0x1234_5678_9ABC_DEF0u64;
        assert_eq!(
            unsafe { clathrate_handle_u64(ptr::null_mut(), &mut u64_val) },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(u64_val, 0);

        u64_val = 0x1234_5678_9ABC_DEF0u64;
        assert_eq!(
            unsafe { clathrate_handle_uniform_u64(ptr::null_mut(), 9, &mut u64_val) },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(u64_val, 0);

        let mut f64_val = 0.5f64;
        assert_eq!(
            unsafe { clathrate_handle_f64_01(ptr::null_mut(), &mut f64_val) },
            CLATHRATE_ERR_NULL_PTR
        );
        assert_eq!(f64_val.to_bits(), 0);

        unsafe { clathrate_free(ptr::null_mut()) };
        unsafe { clathrate_oqs_randombytes(ptr::null_mut(), 0) };
        assert_eq!(clathrate_rng_uniform_u32(0), 0);
        assert_eq!(clathrate_rng_uniform_u32(1), 0);
        assert_eq!(clathrate_rng_uniform_u64(0), 0);
        assert_eq!(clathrate_rng_uniform_u64(1), 0);
    }
}
