// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn main() {
    linux::run();
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{fs, io, ptr};

    use clathrate_sys::{LockPolicy, PageError, SecurePageBox};

    const PAYLOAD: [u8; 64] = [0xa5; 64];

    fn flags_at(address: usize) -> String {
        let smaps = fs::read_to_string("/proc/self/smaps").expect("read Linux smaps");
        let mut contains_address = false;
        for line in smaps.lines() {
            if let Some(flags) = line.strip_prefix("VmFlags:") {
                if contains_address {
                    return flags.trim().to_owned();
                }
            } else if let Some((start, end)) = line
                .split_whitespace()
                .next()
                .and_then(|s| s.split_once('-'))
            {
                if let (Ok(start), Ok(end)) = (
                    usize::from_str_radix(start, 16),
                    usize::from_str_radix(end, 16),
                ) {
                    contains_address = (start..end).contains(&address);
                }
            }
        }
        panic!("no VmFlags for vault allocation");
    }

    fn with_probe_page<T>(len: usize, probe: impl FnOnce(*mut libc::c_void) -> T) -> T {
        let page = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(
            page,
            libc::MAP_FAILED,
            "mmap: {}",
            io::Error::last_os_error()
        );
        let result = probe(page);
        assert_eq!(unsafe { libc::munmap(page, len) }, 0);
        result
    }

    fn check_advice(len: usize, name: &str, advice: libc::c_int, enabled: bool) {
        let result = with_probe_page(len, |page| {
            if unsafe { libc::madvise(page, len, advice) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
        match result {
            Ok(()) => {
                assert!(enabled, "{name} is supported but missing on the vault");
                println!("PASS: {name} appears in VmFlags");
            }
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
                assert!(
                    !enabled,
                    "{name} reported on a kernel that rejected the probe"
                );
                println!("SKIP: {name} unavailable on this kernel (EINVAL)");
            }
            Err(error) => panic!("{name} capability probe failed: {error}"),
        }
    }

    fn check_fork(page: &SecurePageBox<[u8; 64]>) {
        let payload = ptr::from_ref(page.try_get().unwrap());
        // Standalone test executable: no libtest worker threads before fork.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
        if pid == 0 {
            let zeroed = unsafe { payload.read_volatile() } == [0; 64];
            unsafe { libc::_exit(i32::from(!zeroed || !page.is_wiped_on_fork())) };
        }
        let mut status = 0;
        loop {
            if unsafe { libc::waitpid(pid, &mut status, 0) } == pid {
                break;
            }
            let error = io::Error::last_os_error();
            assert_eq!(error.kind(), io::ErrorKind::Interrupted, "waitpid: {error}");
        }
        assert!(libc::WIFEXITED(status), "child status: {status}");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "child payload or canary not wiped"
        );
        assert_eq!(page.try_get(), Ok(&PAYLOAD));
        println!("PASS: fork wiped the child vault and preserved the parent");
    }

    fn check_zero_memlock(len: usize) {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) },
            0,
            "setrlimit: {}",
            io::Error::last_os_error()
        );
        let lock = with_probe_page(len, |page| {
            if unsafe { libc::mlock(page, len) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
        match lock {
            Ok(()) => {
                println!("SKIP: this process can lock memory despite zero RLIMIT_MEMLOCK");
                return;
            }
            Err(error) => assert_eq!(error.raw_os_error(), Some(libc::EPERM), "mlock: {error}"),
        }
        let strict = SecurePageBox::<[u8; 64]>::try_new_with(LockPolicy::Strict, || {
            panic!("strict vault initialized despite refused lock")
        });
        assert!(matches!(strict, Err(PageError::MemoryLockRefused)));
        let best = SecurePageBox::try_new_with(LockPolicy::BestEffort, || PAYLOAD).unwrap();
        assert!(!best.protection_status().memory_locked);
        assert_eq!(best.try_get(), Ok(&PAYLOAD));
        let flags = flags_at(ptr::from_ref(best.try_get().unwrap()).addr());
        assert!(!flags.split_whitespace().any(|flag| flag == "lo"));
        println!("PASS: zero RLIMIT_MEMLOCK rejects Strict and leaves BestEffort unlocked");
    }

    pub(super) fn run() {
        let page = SecurePageBox::try_new_with(LockPolicy::BestEffort, || PAYLOAD).unwrap();
        let status = page.protection_status();
        let flags = flags_at(ptr::from_ref(page.try_get().unwrap()).addr());
        let has = |flag| flags.split_whitespace().any(|value| value == flag);
        assert_eq!(status.memory_locked, has("lo"));
        if status.memory_locked {
            println!("PASS: mlock appears in VmFlags");
        } else {
            let can_lock = with_probe_page(status.allocated_bytes, |ptr| unsafe {
                libc::mlock(ptr, status.allocated_bytes) == 0
            });
            assert!(!can_lock, "mlock works on a probe page but not the vault");
            println!("SKIP: allocation could not be locked under the current limits");
        }
        assert_eq!(status.excluded_from_dumps, has("dd"));
        assert_eq!(status.wipe_on_fork, has("wf"));
        check_advice(
            status.allocated_bytes,
            "MADV_DONTDUMP",
            libc::MADV_DONTDUMP,
            has("dd"),
        );
        check_advice(
            status.allocated_bytes,
            "MADV_WIPEONFORK",
            libc::MADV_WIPEONFORK,
            has("wf"),
        );
        if has("wf") {
            check_fork(&page);
        } else {
            println!("SKIP: child wipe requires MADV_WIPEONFORK");
        }
        drop(page);
        check_zero_memlock(status.allocated_bytes);
    }
}
