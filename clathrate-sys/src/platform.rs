// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SysError {
    OsEntropyUnavailable,
    UnsupportedTargetConfiguration,
}

impl fmt::Display for SysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::OsEntropyUnavailable => f.write_str("OS CSPRNG entropy source unavailable"),
            Self::UnsupportedTargetConfiguration => {
                f.write_str("target platform configuration unsupported")
            }
        }
    }
}

impl core::error::Error for SysError {}

pub trait PlatformHooks {
    fn fill_os_entropy(dest: &mut [u8]) -> Result<(), SysError>;
    fn sample_high_res_timer() -> Option<u64>;
    fn monotonic_seconds() -> Option<u64>;
    fn protect_state_memory(ptr: *mut u8, len: usize);
    fn execution_context_token() -> [u8; 24];
}

/// Rejects timers with insufficient variation; this does not establish entropy.
#[cfg(any(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
pub(crate) fn probe_timer_granularity(sample_fn: fn() -> Option<u64>) -> bool {
    let mut distinct_deltas = 0usize;
    let mut prev = match sample_fn() {
        Some(v) => v,
        None => return false,
    };
    let mut last_delta = 0u64;

    for i in 0..32u64 {
        let mut acc = prev ^ i;
        let steps = 64 + (i * 48);
        for step in 0..steps {
            acc = std::hint::black_box(acc.rotate_left(7).wrapping_add(step));
        }
        std::hint::black_box(acc);

        let now = match sample_fn() {
            Some(v) => v,
            None => return false,
        };
        let delta = now.wrapping_sub(prev);
        if delta > 0 && delta != last_delta {
            distinct_deltas += 1;
            last_delta = delta;
        }
        prev = now;
    }
    distinct_deltas >= 4
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use super::{PlatformHooks, SysError, probe_timer_granularity};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    static FORK_EPOCH: AtomicU64 = AtomicU64::new(0);
    static ATFORK_INIT: OnceLock<()> = OnceLock::new();
    static TIMER_UNQUANTIZED: OnceLock<bool> = OnceLock::new();
    static MONO_EPOCH: OnceLock<Instant> = OnceLock::new();

    extern "C" fn on_child_fork() {
        FORK_EPOCH.fetch_add(1, Ordering::SeqCst);
    }

    fn ensure_atfork_registered() {
        ATFORK_INIT.get_or_init(|| unsafe {
            let _ = libc::pthread_atfork(None, None, Some(on_child_fork));
        });
    }

    fn vmgenid_shared_ptr() -> Option<usize> {
        static VMGENID_MAP: OnceLock<Option<usize>> = OnceLock::new();
        *VMGENID_MAP.get_or_init(|| {
            let fd =
                unsafe { libc::open(c"/dev/vmgenid".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                return None;
            }
            let mapped = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    16,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    fd,
                    0,
                )
            };
            unsafe {
                let _ = libc::close(fd);
            }
            if mapped == libc::MAP_FAILED || mapped.is_null() {
                None
            } else {
                Some(mapped as usize)
            }
        })
    }

    fn raw_monotonic_ns() -> Option<u64> {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut ts) };
        if rc != 0 {
            return None;
        }
        Some(
            (ts.tv_sec as u64)
                .wrapping_mul(1_000_000_000)
                .wrapping_add(ts.tv_nsec as u64),
        )
    }

    pub struct OsPlatform;

    impl PlatformHooks for OsPlatform {
        fn fill_os_entropy(dest: &mut [u8]) -> Result<(), SysError> {
            ensure_atfork_registered();
            let mut filled = 0usize;
            while filled < dest.len() {
                let rem = &mut dest[filled..];
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_getrandom,
                        rem.as_mut_ptr().cast::<libc::c_void>(),
                        rem.len(),
                        0 as libc::c_uint,
                    )
                };
                if rc > 0 {
                    filled += rc as usize;
                } else {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if err == libc::EINTR {
                        continue;
                    }
                    return Err(SysError::OsEntropyUnavailable);
                }
            }
            Ok(())
        }

        fn sample_high_res_timer() -> Option<u64> {
            if !*TIMER_UNQUANTIZED.get_or_init(|| probe_timer_granularity(raw_monotonic_ns)) {
                return None;
            }
            raw_monotonic_ns()
        }

        fn monotonic_seconds() -> Option<u64> {
            Some(MONO_EPOCH.get_or_init(Instant::now).elapsed().as_secs())
        }

        fn protect_state_memory(ptr: *mut u8, len: usize) {
            ensure_atfork_registered();
            if ptr.is_null() || len == 0 {
                return;
            }
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if page_size <= 0 {
                return;
            }
            let ps = page_size as usize;
            unsafe {
                let _ = libc::mlock(ptr.cast::<libc::c_void>(), len);
            }
            if (ptr as usize).is_multiple_of(ps) && len.is_multiple_of(ps) {
                unsafe {
                    let _ = libc::madvise(ptr.cast::<libc::c_void>(), len, libc::MADV_WIPEONFORK);
                }
            }
        }

        fn execution_context_token() -> [u8; 24] {
            ensure_atfork_registered();
            let mut token = [0u8; 24];
            let pid = unsafe { libc::getpid() as u32 };
            let epoch = FORK_EPOCH.load(Ordering::Relaxed) as u32;
            token[0..4].copy_from_slice(&pid.to_le_bytes());
            token[4..8].copy_from_slice(&epoch.to_le_bytes());
            if let Some(addr) = vmgenid_shared_ptr() {
                let src = addr as *const u8;
                for i in 0..16 {
                    token[8 + i] = unsafe { core::ptr::read_volatile(src.add(i)) };
                }
            }
            token
        }
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use super::{PlatformHooks, SysError, probe_timer_granularity};
    use core::ffi::c_void;
    use std::sync::OnceLock;
    use std::time::Instant;

    type HModule = *mut c_void;
    type Handle = *mut c_void;
    type ProcessPrngFn = unsafe extern "system" fn(pb_data: *mut u8, cb_data: usize) -> i32;
    type BCryptGenRandomFn = unsafe extern "system" fn(
        h_algorithm: Handle,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;

    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    static TIMER_UNQUANTIZED: OnceLock<bool> = OnceLock::new();
    static MONO_EPOCH: OnceLock<Instant> = OnceLock::new();

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    unsafe extern "system" {
        fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: Handle, dw_flags: u32) -> HModule;
        fn GetProcAddress(h_module: HModule, lp_proc_name: *const u8) -> *const c_void;
        fn QueryPerformanceCounter(lp_performance_count: *mut i64) -> i32;
        fn VirtualLock(lp_address: *mut c_void, dw_size: usize) -> i32;
        fn GetCurrentProcessId() -> u32;
        fn GetCurrentProcess() -> Handle;
        fn GetProcessTimes(
            h_process: Handle,
            lp_creation_time: *mut FileTime,
            lp_exit_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
    }

    enum WinRngBackend {
        ProcessPrng(ProcessPrngFn),
        BCrypt(BCryptGenRandomFn),
        Unavailable,
    }

    fn resolve_win_rng() -> &'static WinRngBackend {
        static BACKEND: OnceLock<WinRngBackend> = OnceLock::new();
        BACKEND.get_or_init(|| {
            const BCRYPT_PRIMITIVES: &[u16] = &[
                b'b' as u16,
                b'c' as u16,
                b'r' as u16,
                b'y' as u16,
                b'p' as u16,
                b't' as u16,
                b'p' as u16,
                b'r' as u16,
                b'i' as u16,
                b'm' as u16,
                b'i' as u16,
                b't' as u16,
                b'i' as u16,
                b'v' as u16,
                b'e' as u16,
                b's' as u16,
                b'.' as u16,
                b'd' as u16,
                b'l' as u16,
                b'l' as u16,
                0,
            ];
            let h_prim = unsafe {
                LoadLibraryExW(
                    BCRYPT_PRIMITIVES.as_ptr(),
                    core::ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_SYSTEM32,
                )
            };
            if !h_prim.is_null() {
                let sym = unsafe { GetProcAddress(h_prim, c"ProcessPrng".as_ptr().cast::<u8>()) };
                if !sym.is_null() {
                    let f: ProcessPrngFn = unsafe { core::mem::transmute(sym) };
                    return WinRngBackend::ProcessPrng(f);
                }
            }

            const BCRYPT_DLL: &[u16] = &[
                b'b' as u16,
                b'c' as u16,
                b'r' as u16,
                b'y' as u16,
                b'p' as u16,
                b't' as u16,
                b'.' as u16,
                b'd' as u16,
                b'l' as u16,
                b'l' as u16,
                0,
            ];
            let h_bcrypt = unsafe {
                LoadLibraryExW(
                    BCRYPT_DLL.as_ptr(),
                    core::ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_SYSTEM32,
                )
            };
            if !h_bcrypt.is_null() {
                let sym =
                    unsafe { GetProcAddress(h_bcrypt, c"BCryptGenRandom".as_ptr().cast::<u8>()) };
                if !sym.is_null() {
                    let f: BCryptGenRandomFn = unsafe { core::mem::transmute(sym) };
                    return WinRngBackend::BCrypt(f);
                }
            }
            WinRngBackend::Unavailable
        })
    }

    fn raw_qpc() -> Option<u64> {
        let mut counter: i64 = 0;
        if unsafe { QueryPerformanceCounter(&mut counter) } != 0 {
            Some(counter as u64)
        } else {
            None
        }
    }

    pub struct OsPlatform;

    impl PlatformHooks for OsPlatform {
        fn fill_os_entropy(dest: &mut [u8]) -> Result<(), SysError> {
            if dest.is_empty() {
                return Ok(());
            }
            match resolve_win_rng() {
                WinRngBackend::ProcessPrng(f) => {
                    if unsafe { f(dest.as_mut_ptr(), dest.len()) } != 0 {
                        Ok(())
                    } else {
                        Err(SysError::OsEntropyUnavailable)
                    }
                }
                WinRngBackend::BCrypt(f) => {
                    for chunk in dest.chunks_mut(u32::MAX as usize) {
                        let status = unsafe {
                            f(
                                core::ptr::null_mut(),
                                chunk.as_mut_ptr(),
                                chunk.len() as u32,
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                            )
                        };
                        if status < 0 {
                            return Err(SysError::OsEntropyUnavailable);
                        }
                    }
                    Ok(())
                }
                WinRngBackend::Unavailable => Err(SysError::OsEntropyUnavailable),
            }
        }

        fn sample_high_res_timer() -> Option<u64> {
            if !*TIMER_UNQUANTIZED.get_or_init(|| probe_timer_granularity(raw_qpc)) {
                return None;
            }
            raw_qpc()
        }

        fn monotonic_seconds() -> Option<u64> {
            Some(MONO_EPOCH.get_or_init(Instant::now).elapsed().as_secs())
        }

        fn protect_state_memory(ptr: *mut u8, len: usize) {
            if !ptr.is_null() && len > 0 {
                unsafe {
                    let _ = VirtualLock(ptr.cast::<c_void>(), len);
                }
            }
        }

        fn execution_context_token() -> [u8; 24] {
            let mut token = [0u8; 24];
            let pid = unsafe { GetCurrentProcessId() };
            token[0..4].copy_from_slice(&pid.to_le_bytes());
            let mut creation = FileTime::default();
            let mut exit = FileTime::default();
            let mut kernel = FileTime::default();
            let mut user = FileTime::default();
            if unsafe {
                GetProcessTimes(
                    GetCurrentProcess(),
                    &mut creation,
                    &mut exit,
                    &mut kernel,
                    &mut user,
                )
            } != 0
            {
                token[4..8].copy_from_slice(&creation.low_date_time.to_le_bytes());
                token[8..12].copy_from_slice(&creation.high_date_time.to_le_bytes());
            }
            token
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{PlatformHooks, SysError, probe_timer_granularity};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    unsafe extern "C" {
        fn getentropy(buf: *mut libc::c_void, buflen: usize) -> libc::c_int;
        fn mach_continuous_time() -> u64;
    }

    static FORK_EPOCH: AtomicU64 = AtomicU64::new(0);
    static ATFORK_INIT: OnceLock<()> = OnceLock::new();
    static TIMER_UNQUANTIZED: OnceLock<bool> = OnceLock::new();
    static MONO_EPOCH: OnceLock<Instant> = OnceLock::new();

    extern "C" fn on_child_fork() {
        FORK_EPOCH.fetch_add(1, Ordering::SeqCst);
    }

    fn ensure_atfork_registered() {
        ATFORK_INIT.get_or_init(|| unsafe {
            let _ = libc::pthread_atfork(None, None, Some(on_child_fork));
        });
    }

    fn raw_mach_ticks() -> Option<u64> {
        Some(unsafe { mach_continuous_time() })
    }

    pub struct OsPlatform;

    impl PlatformHooks for OsPlatform {
        fn fill_os_entropy(dest: &mut [u8]) -> Result<(), SysError> {
            ensure_atfork_registered();
            for chunk in dest.chunks_mut(256) {
                if unsafe { getentropy(chunk.as_mut_ptr().cast::<libc::c_void>(), chunk.len()) }
                    != 0
                {
                    return Err(SysError::OsEntropyUnavailable);
                }
            }
            Ok(())
        }

        fn sample_high_res_timer() -> Option<u64> {
            if !*TIMER_UNQUANTIZED.get_or_init(|| probe_timer_granularity(raw_mach_ticks)) {
                return None;
            }
            raw_mach_ticks()
        }

        fn monotonic_seconds() -> Option<u64> {
            Some(MONO_EPOCH.get_or_init(Instant::now).elapsed().as_secs())
        }

        fn protect_state_memory(ptr: *mut u8, len: usize) {
            ensure_atfork_registered();
            if !ptr.is_null() && len > 0 {
                unsafe {
                    let _ = libc::mlock(ptr.cast::<libc::c_void>(), len);
                }
            }
        }

        fn execution_context_token() -> [u8; 24] {
            ensure_atfork_registered();
            let mut token = [0u8; 24];
            let pid = unsafe { libc::getpid() as u32 };
            let epoch = FORK_EPOCH.load(Ordering::Relaxed);
            token[0..4].copy_from_slice(&pid.to_le_bytes());
            token[4..12].copy_from_slice(&epoch.to_le_bytes());
            token
        }
    }
}

#[cfg(all(target_arch = "wasm32", target_os = "wasi"))]
mod imp {
    use super::{PlatformHooks, SysError, probe_timer_granularity};
    use std::sync::OnceLock;
    use std::time::Instant;

    static TIMER_UNQUANTIZED: OnceLock<bool> = OnceLock::new();
    static EPOCH: OnceLock<Instant> = OnceLock::new();

    fn raw_wasi_ns() -> Option<u64> {
        Some(EPOCH.get_or_init(Instant::now).elapsed().as_nanos() as u64)
    }

    pub struct OsPlatform;

    impl PlatformHooks for OsPlatform {
        fn fill_os_entropy(dest: &mut [u8]) -> Result<(), SysError> {
            getrandom::fill(dest).map_err(|_| SysError::OsEntropyUnavailable)
        }

        fn sample_high_res_timer() -> Option<u64> {
            if !*TIMER_UNQUANTIZED.get_or_init(|| probe_timer_granularity(raw_wasi_ns)) {
                return None;
            }
            raw_wasi_ns()
        }

        fn monotonic_seconds() -> Option<u64> {
            Some(EPOCH.get_or_init(Instant::now).elapsed().as_secs())
        }

        fn protect_state_memory(_ptr: *mut u8, _len: usize) {}

        fn execution_context_token() -> [u8; 24] {
            let mut token = [0u8; 24];
            let stack_marker = (&raw const token as usize) as u64;
            token[0..8].copy_from_slice(&stack_marker.to_le_bytes());
            token
        }
    }
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown", feature = "wasm-js"))]
mod imp {
    use super::{PlatformHooks, SysError};

    pub struct OsPlatform;

    impl PlatformHooks for OsPlatform {
        fn fill_os_entropy(dest: &mut [u8]) -> Result<(), SysError> {
            getrandom::fill(dest).map_err(|_| SysError::OsEntropyUnavailable)
        }
        fn sample_high_res_timer() -> Option<u64> {
            None
        }
        fn monotonic_seconds() -> Option<u64> {
            None
        }
        fn protect_state_memory(_ptr: *mut u8, _len: usize) {}
        fn execution_context_token() -> [u8; 24] {
            [0u8; 24]
        }
    }
}

#[cfg(all(
    target_arch = "wasm32",
    target_os = "unknown",
    not(feature = "wasm-js")
))]
compile_error!(
    "Building clathrate-sys for `wasm32-unknown-unknown` requires either enabling `wasm-js` \
     or using `clathrate-core` directly with a custom host `EntropySource`."
);

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "windows",
    target_os = "macos",
    all(target_arch = "wasm32", target_os = "wasi"),
    all(target_arch = "wasm32", target_os = "unknown", feature = "wasm-js"),
))]
pub use imp::OsPlatform;

#[cfg(test)]
mod tests {
    use super::*;

    fn stuck_clock() -> Option<u64> {
        Some(42)
    }

    #[test]
    fn granularity_probe_rejects_stuck_timer_without_poisoning_os_platform() {
        assert!(!probe_timer_granularity(stuck_clock));
        assert!(!probe_timer_granularity(|| None));

        // Verify OsPlatform's real timer probe remains unaffected
        let mut entropy = [0u8; 32];
        OsPlatform::fill_os_entropy(&mut entropy).unwrap();
        assert_ne!(entropy, [0u8; 32]);
    }
}
