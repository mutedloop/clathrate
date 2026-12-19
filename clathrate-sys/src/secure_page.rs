// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

use core::fmt;
use core::marker::PhantomData;
use core::mem::{MaybeUninit, align_of, size_of};
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{Ordering, compiler_fence};
use zeroize::Zeroize;

/// ASCII `"CLATHR8!"` (`0x434C_4154_4852_3821`), checked via `read_volatile` to detect
/// Linux `MADV_WIPEONFORK` zeroing before dereferencing `MaybeUninit<T>`.
const LIVE_CANARY: u64 = 0x434C_4154_4852_3821;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockPolicy {
    BestEffort,
    Strict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageProtectionStatus {
    pub allocated_bytes: usize,
    pub page_size: usize,
    pub memory_locked: bool,
    pub wipe_on_fork: bool,
    pub excluded_from_dumps: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageError {
    InvalidPageSize,
    SizeOverflow,
    UnsupportedAlignment { required: usize, page_size: usize },
    AllocationFailed,
    MemoryLockRefused,
    WipedOnFork,
}

impl fmt::Display for PageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for PageError {}

#[derive(Debug, PartialEq, Eq)]
pub enum InitError<E> {
    Page(PageError),
    Init(E),
}

impl<E: fmt::Display> fmt::Display for InitError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Page(e) => write!(f, "secure page allocation error: {e}"),
            Self::Init(e) => write!(f, "vault initialization error: {e}"),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for InitError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Page(e) => Some(e),
            Self::Init(e) => Some(e),
        }
    }
}

#[repr(C)]
struct PageSlot<T> {
    canary: u64,
    payload: MaybeUninit<T>,
}

#[inline(never)]
fn wipe_raw_bytes(ptr: *mut u8, len: usize) {
    for offset in 0..len {
        unsafe {
            ptr::write_volatile(ptr.add(offset), 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
#[allow(dead_code)]
fn round_up_to_page(min_size: usize, page_size: usize) -> Result<usize, PageError> {
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(PageError::InvalidPageSize);
    }
    let non_zero = min_size.max(1);
    let mask = page_size - 1;
    non_zero
        .checked_add(mask)
        .map(|v| v & !mask)
        .ok_or(PageError::SizeOverflow)
}

#[cfg(unix)]
mod sys_alloc {
    use super::{LockPolicy, PageError, PageProtectionStatus, round_up_to_page, wipe_raw_bytes};
    use core::ptr::{self, NonNull};

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const MAP_ANON_FLAG: libc::c_int = libc::MAP_ANONYMOUS;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const MAP_ANON_FLAG: libc::c_int = libc::MAP_ANON;

    pub(super) struct RawRegion {
        ptr: NonNull<u8>,
        status: PageProtectionStatus,
    }

    impl RawRegion {
        pub(super) fn allocate(
            min_size: usize,
            required_align: usize,
            policy: LockPolicy,
        ) -> Result<Self, PageError> {
            let raw_ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if raw_ps <= 0 {
                return Err(PageError::InvalidPageSize);
            }
            let page_size = raw_ps as usize;
            if required_align > page_size {
                return Err(PageError::UnsupportedAlignment {
                    required: required_align,
                    page_size,
                });
            }

            let allocated_bytes = round_up_to_page(min_size, page_size)?;
            let mapped = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    allocated_bytes,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | MAP_ANON_FLAG,
                    -1,
                    0,
                )
            };
            if mapped == libc::MAP_FAILED || mapped.is_null() {
                return Err(PageError::AllocationFailed);
            }
            let ptr = NonNull::new(mapped.cast::<u8>()).ok_or(PageError::AllocationFailed)?;

            let memory_locked = unsafe { libc::mlock(mapped, allocated_bytes) == 0 };
            if policy == LockPolicy::Strict && !memory_locked {
                wipe_raw_bytes(ptr.as_ptr(), allocated_bytes);
                unsafe {
                    let _ = libc::munmap(mapped, allocated_bytes);
                }
                return Err(PageError::MemoryLockRefused);
            }

            #[cfg(any(target_os = "linux", target_os = "android"))]
            let excluded_from_dumps =
                unsafe { libc::madvise(mapped, allocated_bytes, libc::MADV_DONTDUMP) == 0 };
            #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
            let excluded_from_dumps =
                unsafe { libc::madvise(mapped, allocated_bytes, libc::MADV_NOCORE) == 0 };
            #[cfg(not(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "dragonfly"
            )))]
            let excluded_from_dumps = false;

            #[cfg(any(target_os = "linux", target_os = "android"))]
            let wipe_on_fork =
                unsafe { libc::madvise(mapped, allocated_bytes, libc::MADV_WIPEONFORK) == 0 };
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let wipe_on_fork = false;

            Ok(Self {
                ptr,
                status: PageProtectionStatus {
                    allocated_bytes,
                    page_size,
                    memory_locked,
                    wipe_on_fork,
                    excluded_from_dumps,
                },
            })
        }

        #[inline]
        pub(super) fn as_ptr(&self) -> *mut u8 {
            self.ptr.as_ptr()
        }

        #[inline]
        pub(super) fn status(&self) -> PageProtectionStatus {
            self.status
        }
    }

    impl Drop for RawRegion {
        fn drop(&mut self) {
            let raw = self.ptr.as_ptr();
            let len = self.status.allocated_bytes;
            wipe_raw_bytes(raw, len);
            if self.status.memory_locked {
                unsafe {
                    let _ = libc::munlock(raw.cast::<libc::c_void>(), len);
                }
            }
            unsafe {
                let _ = libc::munmap(raw.cast::<libc::c_void>(), len);
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod sys_alloc {
    use super::{LockPolicy, PageError, PageProtectionStatus, round_up_to_page, wipe_raw_bytes};
    use core::ffi::c_void;
    use core::ptr::{self, NonNull};

    const MEM_COMMIT: u32 = 0x0000_1000;
    const MEM_RESERVE: u32 = 0x0000_2000;
    const MEM_RELEASE: u32 = 0x0000_8000;
    const PAGE_READWRITE: u32 = 0x0000_0004;

    #[repr(C)]
    struct SystemInfo {
        oem_id: u32,
        page_size: u32,
        min_app_addr: *mut c_void,
        max_app_addr: *mut c_void,
        active_proc_mask: usize,
        num_processors: u32,
        processor_type: u32,
        alloc_granularity: u32,
        processor_level: u16,
        processor_revision: u16,
    }

    unsafe extern "system" {
        fn GetSystemInfo(lp_system_info: *mut SystemInfo);
        fn VirtualAlloc(
            lp_address: *mut c_void,
            dw_size: usize,
            fl_allocation_type: u32,
            fl_protect: u32,
        ) -> *mut c_void;
        fn VirtualFree(lp_address: *mut c_void, dw_size: usize, dw_free_type: u32) -> i32;
        fn VirtualLock(lp_address: *mut c_void, dw_size: usize) -> i32;
        fn VirtualUnlock(lp_address: *mut c_void, dw_size: usize) -> i32;
    }

    pub(super) struct RawRegion {
        ptr: NonNull<u8>,
        status: PageProtectionStatus,
    }

    impl RawRegion {
        pub(super) fn allocate(
            min_size: usize,
            required_align: usize,
            policy: LockPolicy,
        ) -> Result<Self, PageError> {
            let mut info = SystemInfo {
                oem_id: 0,
                page_size: 0,
                min_app_addr: ptr::null_mut(),
                max_app_addr: ptr::null_mut(),
                active_proc_mask: 0,
                num_processors: 0,
                processor_type: 0,
                alloc_granularity: 0,
                processor_level: 0,
                processor_revision: 0,
            };
            unsafe {
                GetSystemInfo(&mut info);
            }
            let page_size = info.page_size as usize;
            if page_size == 0 || !page_size.is_power_of_two() {
                return Err(PageError::InvalidPageSize);
            }
            if required_align > page_size {
                return Err(PageError::UnsupportedAlignment {
                    required: required_align,
                    page_size,
                });
            }

            let allocated_bytes = round_up_to_page(min_size, page_size)?;
            let mapped = unsafe {
                VirtualAlloc(
                    ptr::null_mut(),
                    allocated_bytes,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            let ptr = NonNull::new(mapped.cast::<u8>()).ok_or(PageError::AllocationFailed)?;

            let memory_locked = unsafe { VirtualLock(mapped, allocated_bytes) != 0 };
            if policy == LockPolicy::Strict && !memory_locked {
                wipe_raw_bytes(ptr.as_ptr(), allocated_bytes);
                unsafe {
                    let _ = VirtualFree(mapped, 0, MEM_RELEASE);
                }
                return Err(PageError::MemoryLockRefused);
            }

            Ok(Self {
                ptr,
                status: PageProtectionStatus {
                    allocated_bytes,
                    page_size,
                    memory_locked,
                    wipe_on_fork: false,
                    excluded_from_dumps: false,
                },
            })
        }

        #[inline]
        pub(super) fn as_ptr(&self) -> *mut u8 {
            self.ptr.as_ptr()
        }

        #[inline]
        pub(super) fn status(&self) -> PageProtectionStatus {
            self.status
        }
    }

    impl Drop for RawRegion {
        fn drop(&mut self) {
            let raw = self.ptr.as_ptr();
            let len = self.status.allocated_bytes;
            wipe_raw_bytes(raw, len);
            if self.status.memory_locked {
                unsafe {
                    let _ = VirtualUnlock(raw.cast::<c_void>(), len);
                }
            }
            unsafe {
                let _ = VirtualFree(raw.cast::<c_void>(), 0, MEM_RELEASE);
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod sys_alloc {
    use super::{LockPolicy, PageError, PageProtectionStatus, wipe_raw_bytes};
    use core::ptr::NonNull;
    use std::alloc::{Layout, alloc_zeroed, dealloc};

    const WASM_CACHE_ALIGN: usize = 64;

    pub(super) struct RawRegion {
        ptr: NonNull<u8>,
        layout: Layout,
        status: PageProtectionStatus,
    }

    impl RawRegion {
        pub(super) fn allocate(
            min_size: usize,
            required_align: usize,
            policy: LockPolicy,
        ) -> Result<Self, PageError> {
            if policy == LockPolicy::Strict {
                return Err(PageError::MemoryLockRefused);
            }
            let align = required_align.max(WASM_CACHE_ALIGN);
            let size = min_size.max(align);
            let layout =
                Layout::from_size_align(size, align).map_err(|_| PageError::SizeOverflow)?;
            let raw = unsafe { alloc_zeroed(layout) };
            let ptr = NonNull::new(raw).ok_or(PageError::AllocationFailed)?;

            Ok(Self {
                ptr,
                layout,
                status: PageProtectionStatus {
                    allocated_bytes: layout.size(),
                    page_size: align,
                    memory_locked: false,
                    wipe_on_fork: false,
                    excluded_from_dumps: false,
                },
            })
        }

        #[inline]
        pub(super) fn as_ptr(&self) -> *mut u8 {
            self.ptr.as_ptr()
        }

        #[inline]
        pub(super) fn status(&self) -> PageProtectionStatus {
            self.status
        }
    }

    impl Drop for RawRegion {
        fn drop(&mut self) {
            wipe_raw_bytes(self.ptr.as_ptr(), self.layout.size());
            unsafe {
                dealloc(self.ptr.as_ptr(), self.layout);
            }
        }
    }
}

/// Page-isolated, `mlock`/`VirtualLock`-protected secret container that omits `Clone`/`Copy`
/// and safely tolerates kernel zeroing (`MADV_WIPEONFORK`) via a volatile canary.
pub struct SecurePageBox<T> {
    region: sys_alloc::RawRegion,
    _marker: PhantomData<T>,
}

unsafe impl<T: Send> Send for SecurePageBox<T> {}
unsafe impl<T: Sync> Sync for SecurePageBox<T> {}

impl<T> SecurePageBox<T> {
    pub fn try_new_with<F>(policy: LockPolicy, init: F) -> Result<Self, PageError>
    where
        F: FnOnce() -> T,
    {
        match unsafe {
            Self::try_init_ptr(policy, |dst| {
                dst.write(init());
                Ok::<(), core::convert::Infallible>(())
            })
        } {
            Ok(boxed) => Ok(boxed),
            Err(InitError::Page(e)) => Err(e),
            Err(InitError::Init(never)) => match never {},
        }
    }

    /// Allocates a protected page and initializes `T` directly at `dst`.
    ///
    /// # Safety
    /// If `init(dst)` returns `Ok(())`, `dst` must point to a valid, fully initialized `T`.
    pub unsafe fn try_init_ptr<F, E>(policy: LockPolicy, init: F) -> Result<Self, InitError<E>>
    where
        F: FnOnce(*mut T) -> Result<(), E>,
    {
        let region = sys_alloc::RawRegion::allocate(
            size_of::<PageSlot<T>>(),
            align_of::<PageSlot<T>>(),
            policy,
        )
        .map_err(InitError::Page)?;

        let slot = region.as_ptr().cast::<PageSlot<T>>();
        let payload_ptr = unsafe { (*slot).payload.as_mut_ptr() };
        init(payload_ptr).map_err(InitError::Init)?;

        compiler_fence(Ordering::Release);
        unsafe {
            ptr::write_volatile(&raw mut (*slot).canary, LIVE_CANARY);
        }

        Ok(Self {
            region,
            _marker: PhantomData,
        })
    }

    #[inline]
    fn slot_ptr(&self) -> *mut PageSlot<T> {
        self.region.as_ptr().cast::<PageSlot<T>>()
    }

    #[inline]
    pub fn is_wiped_on_fork(&self) -> bool {
        let canary = unsafe { ptr::read_volatile(&raw const (*self.slot_ptr()).canary) };
        canary != LIVE_CANARY
    }

    #[inline]
    pub fn protection_status(&self) -> PageProtectionStatus {
        self.region.status()
    }

    #[inline]
    pub fn try_get(&self) -> Result<&T, PageError> {
        if self.is_wiped_on_fork() {
            return Err(PageError::WipedOnFork);
        }
        Ok(unsafe { (*self.slot_ptr()).payload.assume_init_ref() })
    }

    #[inline]
    pub fn try_get_mut(&mut self) -> Result<&mut T, PageError> {
        if self.is_wiped_on_fork() {
            return Err(PageError::WipedOnFork);
        }
        Ok(unsafe { (*self.slot_ptr()).payload.assume_init_mut() })
    }

    pub fn get_mut_or_reinit<F, E>(&mut self, reinit: F) -> Result<&mut T, E>
    where
        F: FnOnce() -> Result<T, E>,
    {
        if !self.is_wiped_on_fork() {
            return Ok(unsafe { (*self.slot_ptr()).payload.assume_init_mut() });
        }

        let slot = self.slot_ptr();
        wipe_raw_bytes(slot.cast::<u8>(), size_of::<PageSlot<T>>());

        let fresh = reinit()?;
        unsafe {
            (*slot).payload.write(fresh);
            compiler_fence(Ordering::Release);
            ptr::write_volatile(&raw mut (*slot).canary, LIVE_CANARY);
            Ok((*slot).payload.assume_init_mut())
        }
    }

    pub fn force_reinit_with<F, E>(&mut self, reinit: F) -> Result<&mut T, E>
    where
        F: FnOnce() -> Result<T, E>,
    {
        let slot = self.slot_ptr();
        if !self.is_wiped_on_fork() {
            unsafe {
                ptr::write_volatile(&raw mut (*slot).canary, 0);
                compiler_fence(Ordering::SeqCst);
                ptr::drop_in_place((*slot).payload.as_mut_ptr());
            }
        }
        wipe_raw_bytes(slot.cast::<u8>(), size_of::<PageSlot<T>>());

        let fresh = reinit()?;
        unsafe {
            (*slot).payload.write(fresh);
            compiler_fence(Ordering::Release);
            ptr::write_volatile(&raw mut (*slot).canary, LIVE_CANARY);
            Ok((*slot).payload.assume_init_mut())
        }
    }
}

impl<T: Default> SecurePageBox<T> {
    pub fn try_new_default(policy: LockPolicy) -> Result<Self, PageError> {
        Self::try_new_with(policy, T::default)
    }
}

impl<T> fmt::Debug for SecurePageBox<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurePageBox")
            .field("wiped_on_fork", &self.is_wiped_on_fork())
            .field("status", &self.protection_status())
            .field("payload", &"<redacted>")
            .finish()
    }
}

impl<T> Deref for SecurePageBox<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.try_get()
            .expect("SecurePageBox wiped on fork; use get_mut_or_reinit()")
    }
}

impl<T> DerefMut for SecurePageBox<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.try_get_mut()
            .expect("SecurePageBox wiped on fork; use get_mut_or_reinit()")
    }
}

impl<T> Drop for SecurePageBox<T> {
    fn drop(&mut self) {
        let slot = self.slot_ptr();
        if !self.is_wiped_on_fork() {
            unsafe {
                ptr::write_volatile(&raw mut (*slot).canary, 0);
                compiler_fence(Ordering::SeqCst);
                ptr::drop_in_place((*slot).payload.as_mut_ptr());
            }
        }
    }
}

pub struct VaultedDrbg<D> {
    pub drbg: D,
    pub context_token: [u8; 24],
    pub last_seed_epoch_secs: Option<u64>,
}

impl<D: Zeroize> Zeroize for VaultedDrbg<D> {
    fn zeroize(&mut self) {
        self.drbg.zeroize();
        self.context_token.zeroize();
        self.last_seed_epoch_secs = None;
    }
}

impl SecurePageBox<VaultedDrbg<clathrate_core::Xdrbg256>> {
    pub fn new_unseeded_xdrbg256(
        policy: LockPolicy,
        context_token: [u8; 24],
    ) -> Result<Self, PageError> {
        Self::try_new_with(policy, || VaultedDrbg {
            drbg: clathrate_core::Xdrbg256::new_unseeded(),
            context_token,
            last_seed_epoch_secs: None,
        })
    }
}

impl SecurePageBox<VaultedDrbg<clathrate_core::Xdrbg512>> {
    pub fn new_unseeded_xdrbg512(
        policy: LockPolicy,
        context_token: [u8; 24],
    ) -> Result<Self, PageError> {
        Self::try_new_with(policy, || VaultedDrbg {
            drbg: clathrate_core::Xdrbg512::new_unseeded(),
            context_token,
            last_seed_epoch_secs: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_page_box_lifecycle_and_simulated_fork_wipe() {
        let mut page =
            SecurePageBox::try_new_with(LockPolicy::BestEffort, || [0x5Au8; 64]).unwrap();
        assert!(!page.is_wiped_on_fork());
        assert_eq!(*page, [0x5Au8; 64]);

        // Simulate MADV_WIPEONFORK zeroing the page
        let raw_slot = page.slot_ptr().cast::<u8>();
        wipe_raw_bytes(raw_slot, size_of::<PageSlot<[u8; 64]>>());
        assert!(page.is_wiped_on_fork());
        assert_eq!(page.try_get(), Err(PageError::WipedOnFork));

        // Recover cleanly via get_mut_or_reinit
        let recovered = page
            .get_mut_or_reinit(|| Ok::<_, ()>([0xA5u8; 64]))
            .unwrap();
        assert_eq!(*recovered, [0xA5u8; 64]);
        assert!(!page.is_wiped_on_fork());
    }
}
