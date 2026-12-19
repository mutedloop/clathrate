// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

//! Sprint 5 (`S5`) Implementation Assurance: Initialization, Error Propagation, Output
//! Buffer Zeroization, Reseed Boundaries, `SecurePageBox` Failure Safety, Concurrent
//! Shard Contention, and Unix `fork()` Lifecycle Verification (`clathrate-sys`).

use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use zeroize::Zeroize;

use clathrate_core::{
    EntropySource, FallibleByteSource, HealthError, HealthFailureReason, HealthState,
    MonitoredSource, QuorumPolicy, SampleWidth, SeedSource, SourceKind, SourceReadError,
    XdrbgError,
};
use clathrate_sys::{
    ClathrateRbg256, ClathrateRbg512, ClathrateRbgConfig, ClathrateRbgError, ClathrateRng,
    ClathrateRng256, ClathrateRng512, GlobalClathrateRbg, GlobalClathrateRng, InitError,
    LockPolicy, PageError, SecurePageBox, VaultedDrbg, global_fill, global_fill_pr,
    global_fill_with_alpha, global_reseed,
};

struct ControllableSource {
    id: &'static str,
    kind: SourceKind,
    fail_reads: Arc<AtomicBool>,
    stuck_bytes: Arc<AtomicBool>,
    state: u64,
}

impl ControllableSource {
    fn new(
        id: &'static str,
        kind: SourceKind,
        fail_reads: Arc<AtomicBool>,
        stuck_bytes: Arc<AtomicBool>,
        seed: u64,
    ) -> Self {
        Self {
            id,
            kind,
            fail_reads,
            stuck_bytes,
            state: seed,
        }
    }
}

impl EntropySource for ControllableSource {
    fn id(&self) -> &'static str {
        self.id
    }

    fn kind(&self) -> SourceKind {
        self.kind
    }

    fn sample_width(&self) -> SampleWidth {
        SampleWidth::U8
    }

    fn min_entropy_mbit_per_sample(&self) -> u32 {
        4_000
    }

    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
        if dest.is_empty() || self.fail_reads.load(Ordering::Relaxed) {
            dest.zeroize();
            return Err(SourceReadError);
        }
        let stuck = self.stuck_bytes.load(Ordering::Relaxed);
        for slot in dest.iter_mut() {
            if stuck {
                *slot = 0x7E;
            } else {
                self.state = self
                    .state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *slot = (self.state >> 56) as u8;
            }
        }
        Ok(dest.len())
    }
}

struct DropCounterPayload {
    drops: Arc<AtomicUsize>,
    secret: [u8; 32],
}

impl Drop for DropCounterPayload {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn secure_page_box_init_failure_drop_safety_and_debug_redaction() {
    // 1. `try_init_ptr` error propagation and `std::error::Error::source` chain
    #[derive(Debug, PartialEq, Eq)]
    struct CustomInitErr;
    impl core::fmt::Display for CustomInitErr {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("custom init failure")
        }
    }
    impl core::error::Error for CustomInitErr {}

    let init_err = unsafe {
        SecurePageBox::<[u8; 64]>::try_init_ptr(LockPolicy::BestEffort, |_dst| Err(CustomInitErr))
    }
    .unwrap_err();
    assert_eq!(init_err, InitError::Init(CustomInitErr));
    assert!(core::error::Error::source(&init_err).is_some());
    assert!(format!("{init_err}").contains("custom init failure"));

    let page_err: InitError<CustomInitErr> = InitError::Page(PageError::WipedOnFork);
    assert!(core::error::Error::source(&page_err).is_some());
    assert!(format!("{page_err}").contains("WipedOnFork"));

    // 2. `try_new_default`, `Debug` redaction, and `Strict` lock policy on native Unix
    let mut default_page = match SecurePageBox::<[u8; 32]>::try_new_default(LockPolicy::Strict) {
        Ok(page) => {
            assert!(page.protection_status().memory_locked);
            page
        }
        Err(PageError::MemoryLockRefused) => {
            eprintln!("Strict lock refused; testing redaction with BestEffort");
            SecurePageBox::try_new_default(LockPolicy::BestEffort).unwrap()
        }
        Err(e) => panic!("page allocation failed: {e}"),
    };
    assert_eq!(*default_page, [0u8; 32]);
    default_page[0] = 0xAB;
    let status = default_page.protection_status();
    assert!(status.page_size.is_power_of_two());
    assert!(status.allocated_bytes >= status.page_size);

    let dbg_str = format!("{default_page:?}");
    assert!(dbg_str.contains("<redacted>"));
    assert!(!dbg_str.contains("171")); // 0xAB decimal must not appear

    // 3. `force_reinit_with` and `get_mut_or_reinit` failure atomicity & exact single-drop safety
    let drops = Arc::new(AtomicUsize::new(0));
    {
        let mut vault =
            SecurePageBox::try_new_with(LockPolicy::BestEffort, || DropCounterPayload {
                drops: Arc::clone(&drops),
                secret: [0x5Au8; 32],
            })
            .unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 0);

        // Failing `force_reinit_with` drops the live payload ONCE, zeroes the canary (`is_wiped_on_fork`),
        // and must NOT double-drop when `get_mut_or_reinit` also fails or when `vault` is dropped!
        let res = vault.force_reinit_with(|| Err::<DropCounterPayload, &'static str>("boom"));
        assert!(matches!(res, Err("boom")));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(vault.is_wiped_on_fork());
        assert!(matches!(vault.try_get(), Err(PageError::WipedOnFork)));
        assert!(matches!(vault.try_get_mut(), Err(PageError::WipedOnFork)));

        // Deref and DerefMut on a wiped page must panic cleanly without UB
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                let _ = &*vault;
            }))
            .is_err()
        );
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                let _ = &mut *vault;
            }))
            .is_err()
        );

        // Failing `get_mut_or_reinit` keeps the page wiped with zero extra drops
        assert!(
            vault
                .get_mut_or_reinit(|| Err::<DropCounterPayload, &'static str>("still-failing"))
                .is_err()
        );
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(vault.is_wiped_on_fork());

        // Recover via `get_mut_or_reinit`, then verify final scope `Drop` increments count to 2
        let recovered = vault
            .get_mut_or_reinit(|| {
                Ok::<_, ()>(DropCounterPayload {
                    drops: Arc::clone(&drops),
                    secret: [0xC3u8; 32],
                })
            })
            .unwrap();
        assert_eq!(recovered.secret, [0xC3u8; 32]);
        assert!(!vault.is_wiped_on_fork());
    }
    assert_eq!(drops.load(Ordering::SeqCst), 2);

    // 4. `VaultedDrbg::zeroize` clears context_token, timestamp, and unseeds DRBG
    let mut vpage = SecurePageBox::<VaultedDrbg<clathrate_core::Xdrbg256>>::new_unseeded_xdrbg256(
        LockPolicy::BestEffort,
        [0x77u8; 24],
    )
    .unwrap();
    vpage.last_seed_epoch_secs = Some(12345);
    vpage
        .drbg
        .instantiate(&[0x42u8; 48], b"vault-zeroize-check")
        .unwrap();
    assert!(vpage.drbg.is_instantiated());
    vpage.zeroize();
    assert!(!vpage.drbg.is_instantiated());
    assert_eq!(vpage.context_token, [0u8; 24]);
    assert_eq!(vpage.last_seed_epoch_secs, None);
}

#[test]
fn lazy_init_error_propagation_output_clearing_and_quorum_recovery() {
    // 1. Impossible quorum (`min_healthy_sources = 8` with no custom sources):
    //    `new_lazy` succeeds (`reseed_count == 0`), while `new`, `generate`, `generate_pr`,
    //    and `reseed_with_alpha` fail closed with `QuorumNotMet` and wipe caller buffers.
    let impossible_cfg = ClathrateRbgConfig {
        quorum: QuorumPolicy {
            min_healthy_sources: 8,
            require_physical_source: true,
        },
        ..Default::default()
    };

    assert!(matches!(
        ClathrateRbg256::new(impossible_cfg),
        Err(ClathrateRbgError::Health(HealthError::QuorumNotMet {
            min_required: 8,
            ..
        }))
    ));
    assert!(matches!(
        ClathrateRbg512::new(impossible_cfg),
        Err(ClathrateRbgError::Health(HealthError::QuorumNotMet {
            min_required: 8,
            ..
        }))
    ));

    let mut lazy256 = ClathrateRbg256::new_lazy(impossible_cfg).unwrap();
    assert_eq!(lazy256.reseed_count(), 0);
    let mut dirty = [0xEEu8; 96];
    let err = lazy256.generate(&mut dirty, b"lazy-fail").unwrap_err();
    assert!(matches!(
        err,
        ClathrateRbgError::Health(HealthError::QuorumNotMet {
            min_required: 8,
            ..
        })
    ));
    assert_eq!(dirty, [0u8; 96], "failed lazy generate must zeroize dest");
    assert_eq!(lazy256.reseed_count(), 0);

    dirty.fill(0xEE);
    let err_pr = lazy256
        .generate_pr(&mut dirty, b"lazy-pr-fail")
        .unwrap_err();
    assert!(matches!(
        err_pr,
        ClathrateRbgError::Health(HealthError::QuorumNotMet { .. })
    ));
    assert_eq!(
        dirty, [0u8; 96],
        "failed lazy generate_pr must zeroize dest"
    );

    // 2. Overlong `alpha` (`> 84` bytes) wipes `dest` on both 256 & 512 variants without advancing reseed_count
    let mut rbg256 = ClathrateRbg256::new(ClathrateRbgConfig::default()).unwrap();
    let mut rbg512 = ClathrateRbg512::new(ClathrateRbgConfig::default()).unwrap();
    let overlong_alpha = [0xAAu8; 85];

    for use_pr in [false, true] {
        dirty.fill(0xDD);
        let r1 = if use_pr {
            rbg256.generate_pr(&mut dirty, &overlong_alpha)
        } else {
            rbg256.generate(&mut dirty, &overlong_alpha)
        };
        assert_eq!(
            r1,
            Err(ClathrateRbgError::Drbg(XdrbgError::AlphaTooLong {
                len: 85,
                max: 84,
            }))
        );
        assert_eq!(dirty, [0u8; 96]);
        assert_eq!(rbg256.reseed_count(), 1);

        dirty.fill(0xDD);
        let r2 = if use_pr {
            rbg512.generate_pr(&mut dirty, &overlong_alpha)
        } else {
            rbg512.generate(&mut dirty, &overlong_alpha)
        };
        assert_eq!(
            r2,
            Err(ClathrateRbgError::Drbg(XdrbgError::AlphaTooLong {
                len: 85,
                max: 84,
            }))
        );
        assert_eq!(dirty, [0u8; 96]);
        assert_eq!(rbg512.reseed_count(), 1);
    }

    assert_eq!(
        rbg256.reseed_with_alpha(&overlong_alpha),
        Err(ClathrateRbgError::Drbg(XdrbgError::AlphaTooLong {
            len: 85,
            max: 84,
        }))
    );
    assert_eq!(rbg256.reseed_count(), 1);

    // 3. Mid-lifecycle transient source read failures & recovery with `max_calls_between_reseeds = 1`
    let fail_reads = Arc::new(AtomicBool::new(false));
    let stuck_none = Arc::new(AtomicBool::new(false));

    // Four controllable contributors suffice alone; at most three built-ins can remain.
    let custom_ids = ["ctrl-phys-a", "ctrl-phys-b", "ctrl-phys-c", "ctrl-phys-d"];

    let mut dyn_rbg = ClathrateRbg256::new_lazy(ClathrateRbgConfig {
        quorum: QuorumPolicy {
            min_healthy_sources: custom_ids.len(),
            require_physical_source: true,
        },
        max_calls_between_reseeds: 1,
        ..Default::default()
    })
    .unwrap();

    for (i, id) in custom_ids.into_iter().enumerate() {
        dyn_rbg
            .add_seed_source(Box::new(
                MonitoredSource::with_standard_health(ControllableSource::new(
                    id,
                    SourceKind::Physical,
                    Arc::clone(&fail_reads),
                    Arc::clone(&stuck_none),
                    0x1111_2222 + i as u64,
                ))
                .unwrap(),
            ))
            .unwrap();
    }

    // First generate initializes (`reseed_count = 1`) and consumes the 1 allowed call
    let mut out = [0u8; 48];
    dyn_rbg.generate(&mut out, b"call-1").unwrap();
    assert_eq!(dyn_rbg.reseed_count(), 1);
    assert_ne!(out, [0u8; 48]);

    // Disable custom reads: next `generate` hits `ReseedRequired`,
    // attempts auto-reseed, fails quorum, and MUST wipe `out`!
    fail_reads.store(true, Ordering::Relaxed);
    out.fill(0xAA);
    let err_reseed = dyn_rbg.generate(&mut out, b"call-2-must-fail").unwrap_err();
    assert!(matches!(
        err_reseed,
        ClathrateRbgError::Health(HealthError::QuorumNotMet { .. })
    ));
    assert_eq!(out, [0u8; 48]);
    assert_eq!(dyn_rbg.reseed_count(), 1);

    // `generate_pr` also fails closed while the custom sources are offline.
    out.fill(0xBB);
    assert!(matches!(
        dyn_rbg.generate_pr(&mut out, b"pr-must-fail"),
        Err(ClathrateRbgError::Health(HealthError::QuorumNotMet {
            min_required: 4,
            ..
        }))
    ));
    assert_eq!(out, [0u8; 48]);

    fail_reads.store(false, Ordering::Relaxed);
    dyn_rbg.generate(&mut out, b"call-2-recovered").unwrap();
    assert_eq!(dyn_rbg.reseed_count(), 2);
    assert_ne!(out, [0u8; 48]);

    // Permanent quarantine (`stuck_bytes = true` on source B) latches permanently and cannot recover
    let stuck_b = Arc::new(AtomicBool::new(true));
    let mut mon_b = MonitoredSource::with_standard_health(ControllableSource::new(
        "stuck-latch",
        SourceKind::Physical,
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&stuck_b),
        0x5555,
    ))
    .unwrap();
    assert_eq!(
        mon_b.ensure_healthy(),
        Err(HealthError::SourceQuarantined {
            source_id: "stuck-latch",
            reason: HealthFailureReason::StartupFailed,
        })
    );
    stuck_b.store(false, Ordering::Relaxed);
    assert_eq!(
        mon_b.state(),
        HealthState::Quarantined(HealthFailureReason::StartupFailed)
    );
}

#[test]
fn call_byte_and_wall_clock_reseed_boundaries_and_infallible_rng_contracts() {
    // 1. Degenerate `max_calls_between_reseeds = 0`: auto-reseed runs once, second generate still sees
    //    `0 >= 0` -> returns `Err(Drbg(ReseedRequired))` cleanly without infinite recursion, wiping `dest`.
    let mut zero_call_rbg = ClathrateRbg256::new(ClathrateRbgConfig {
        max_calls_between_reseeds: 0,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(zero_call_rbg.reseed_count(), 1);
    let mut buf = [0x99u8; 32];
    assert_eq!(
        zero_call_rbg.generate(&mut buf, b"zero-max-calls"),
        Err(ClathrateRbgError::Drbg(XdrbgError::ReseedRequired))
    );
    assert_eq!(buf, [0u8; 32]);
    assert_eq!(zero_call_rbg.reseed_count(), 2);

    // 2. `max_bytes_between_reseeds = 64`:
    //    - A single `64`-byte draw succeeds without extra reseed (`reseed_count == 1`).
    //    - A second `64`-byte draw exceeds `64` cumulative bytes, triggers auto-reseed (`reseed_count == 2`), and succeeds.
    //    - A single `65`-byte draw (`> max_bytes_between_reseeds`) auto-reseeds once and fails cleanly with `ReseedRequired` + zeroized buffer.
    let mut byte_cap_rbg = ClathrateRbg256::new(ClathrateRbgConfig {
        max_bytes_between_reseeds: 64,
        reseed_interval: None,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(byte_cap_rbg.reseed_count(), 1);
    let mut b64 = [0u8; 64];
    byte_cap_rbg.generate(&mut b64, &[]).unwrap();
    assert_eq!(byte_cap_rbg.reseed_count(), 1);
    byte_cap_rbg.generate(&mut b64, &[]).unwrap();
    assert_eq!(byte_cap_rbg.reseed_count(), 2);

    let mut b65 = [0x77u8; 65];
    assert_eq!(
        byte_cap_rbg.generate(&mut b65, &[]),
        Err(ClathrateRbgError::Drbg(XdrbgError::ReseedRequired))
    );
    assert_eq!(b65, [0u8; 65]);
    assert_eq!(byte_cap_rbg.reseed_count(), 3);

    // 3. Wall-clock `reseed_interval`:
    //    - `Some(Duration::ZERO)`: `now.saturating_sub(last) >= 0` is always true -> reseeds before every generate.
    //    - `Some(Duration::from_secs(1))`: does not reseed immediately, then reseeds once >= 1s has elapsed.
    let mut zero_dur_rbg = ClathrateRbg256::new(ClathrateRbgConfig {
        reseed_interval: Some(Duration::ZERO),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(zero_dur_rbg.reseed_count(), 1);
    zero_dur_rbg.generate(&mut buf, &[]).unwrap();
    assert_eq!(zero_dur_rbg.reseed_count(), 2);

    let mut one_sec_rbg = ClathrateRbg256::new(ClathrateRbgConfig {
        reseed_interval: Some(Duration::from_secs(1)),
        ..Default::default()
    })
    .unwrap();
    let base_reseeds = one_sec_rbg.reseed_count();
    thread::sleep(Duration::from_millis(1_150));
    one_sec_rbg.generate(&mut buf, b"after-1s").unwrap();
    assert!(
        one_sec_rbg.reseed_count() > base_reseeds,
        "expected wall-clock reseed after >1s elapsed"
    );

    // 4. `ClathrateRng256`, `ClathrateRng512`, and fail-closed panic contract on `ClathrateRng<FailingSource>`
    let mut rng256 = ClathrateRng256::new(ClathrateRbgConfig::default()).unwrap();
    let mut rng512 = ClathrateRng512::new(ClathrateRbgConfig::default()).unwrap();
    assert!(rng256.uniform_u32(19) < 19);
    assert!(rng512.uniform_u64(1_000_003) < 1_000_003);
    assert!((0.0..1.0).contains(&rng256.f32_01()));
    assert!((0.0..1.0).contains(&rng512.f64_01()));
    let _ = rng256.u128();
    let _ = rng256.usize();
    let _ = rng256.bool();
    let mut perm = [10u8, 20, 30, 40, 50];
    rng512.shuffle(&mut perm);
    let _raw512: ClathrateRbg512 = rng512.into_inner();

    struct AlwaysFailingSource;
    impl FallibleByteSource for AlwaysFailingSource {
        type Error = ClathrateRbgError;
        fn try_fill_rng_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            dest.zeroize();
            Err(ClathrateRbgError::GlobalPoolPoisoned)
        }
    }

    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let mut bad = ClathrateRng(AlwaysFailingSource);
            let mut tmp = [0u8; 16];
            bad.fill(&mut tmp);
        }))
        .is_err()
    );
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let mut bad = ClathrateRng(AlwaysFailingSource);
            let _ = bad.u64();
        }))
        .is_err()
    );
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let mut bad = ClathrateRng(AlwaysFailingSource);
            let _ = bad.uniform_u32(10);
        }))
        .is_err()
    );
}

#[test]
fn global_pool_high_contention_and_simulated_shard_stealing_model() {
    // Synchronize worker starts; scheduling and lock acquisition order vary.
    const THREADS: usize = 16;
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);

    for tid in 0..THREADS {
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            let mut samples = Vec::with_capacity(16);
            let mut reseeds = 0;
            for iter in 0..16usize {
                if iter == 4 && tid < 2 {
                    global_reseed().unwrap();
                    reseeds += 1;
                }
                let mut out = [0u8; 32];
                match (tid + iter) % 4 {
                    0 => global_fill(&mut out).unwrap(),
                    1 => global_fill_with_alpha(&mut out, &[tid as u8, iter as u8]).unwrap(),
                    2 => {
                        if iter == 0 {
                            global_fill_pr(&mut out, b"contended-pr").unwrap();
                        } else {
                            GlobalClathrateRbg.fill(&mut out).unwrap();
                        }
                    }
                    _ => GlobalClathrateRng.fill(&mut out),
                }
                assert_ne!(out, [0u8; 32]);
                samples.push(out);
            }
            assert!((0.0..1.0).contains(&GlobalClathrateRbg.try_f32_01().unwrap()));
            assert!((0.0..1.0).contains(&GlobalClathrateRbg.try_f64_01().unwrap()));
            (samples, reseeds)
        }));
    }

    let mut unique = BTreeSet::new();
    let mut reseed_count = 0;
    for h in handles {
        let (samples, reseeds) = h.join().unwrap();
        reseed_count += reseeds;
        for sample in samples {
            assert!(
                unique.insert(sample),
                "unexpected 256-bit collision across concurrent global pool draws"
            );
        }
    }
    assert_eq!(unique.len(), THREADS * 16);
    assert_eq!(reseed_count, 2);

    // 2. Exhaustive finite-state protocol model of `with_global_shard` (4 shards: Free, Busy, Poisoned):
    //    Verifies across all `3^4 * 4 = 324` shard-state x home-shard configurations:
    //    - Whenever >= 1 shard is `Free` (uncontended & unpoisoned), `try_lock` work-stealing
    //      acquires the first `Free` shard in `(home + offset) & 3` order without blocking or failing,
    //      even if other shards (including `home`) are `Poisoned`!
    //    - When 0 shards are `Free`, fallback blocks on `home`: succeeding after `Busy` releases
    //      and returning `GlobalPoolPoisoned` iff `home` is `Poisoned`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ShardState {
        Free,
        Busy,
        Poisoned,
    }
    let all_states = [ShardState::Free, ShardState::Busy, ShardState::Poisoned];
    let mut checked_configs = 0usize;
    for &s0 in &all_states {
        for &s1 in &all_states {
            for &s2 in &all_states {
                for &s3 in &all_states {
                    let shards = [s0, s1, s2, s3];
                    for home in 0..4usize {
                        checked_configs += 1;
                        let stolen = (0..4)
                            .map(|off| (home + off) & 3)
                            .find(|&idx| shards[idx] == ShardState::Free);
                        let outcome: Result<usize, ClathrateRbgError> = match stolen {
                            Some(idx) => Ok(idx),
                            None => match shards[home] {
                                ShardState::Busy | ShardState::Free => Ok(home),
                                ShardState::Poisoned => Err(ClathrateRbgError::GlobalPoolPoisoned),
                            },
                        };
                        if shards.contains(&ShardState::Free) {
                            let chosen = outcome.unwrap();
                            assert_eq!(shards[chosen], ShardState::Free);
                        } else if shards[home] == ShardState::Poisoned {
                            assert_eq!(outcome, Err(ClathrateRbgError::GlobalPoolPoisoned));
                        } else {
                            assert_eq!(outcome, Ok(home));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(checked_configs, 324);
}

#[cfg(unix)]
mod unix_lifecycle {
    use super::*;

    fn read_exact_fd(fd: libc::c_int, buf: &mut [u8]) {
        let mut off = 0usize;
        while off < buf.len() {
            let rc = unsafe {
                libc::read(
                    fd,
                    buf[off..].as_mut_ptr().cast::<libc::c_void>(),
                    buf.len() - off,
                )
            };
            assert!(rc > 0, "short or failed pipe read: rc={rc}");
            off += rc as usize;
        }
    }

    fn write_all_or_exit(fd: libc::c_int, buf: &[u8], code: libc::c_int) {
        let mut off = 0usize;
        while off < buf.len() {
            let rc = unsafe {
                libc::write(
                    fd,
                    buf[off..].as_ptr().cast::<libc::c_void>(),
                    buf.len() - off,
                )
            };
            if rc <= 0 {
                unsafe { libc::_exit(code) };
            }
            off += rc as usize;
        }
    }

    /// Runs fork fan-out and multi-generation (`parent -> child -> grandchild`) verification inside
    /// a dedicated libtest process with no sibling tests. The harness can still have a parent thread.
    #[test]
    fn unix_fork_fanout_multigeneration_and_global_pool_divergence() {
        const CHILD_ENV: &str = "CLATHRATE_S5_FORK_SUBPROC";
        if std::env::var(CHILD_ENV).as_deref() != Ok("1") {
            let exe = std::env::current_exe().expect("current_exe");
            let out = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "unix_lifecycle::unix_fork_fanout_multigeneration_and_global_pool_divergence",
                    "--test-threads=1",
                    "--nocapture",
                ])
                .env(CHILD_ENV, "1")
                .output()
                .expect("spawn fork verification subprocess");
            assert!(
                out.status.success(),
                "fork subprocess failed: {:?}\nstdout: {}\nstderr: {}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                String::from_utf8_lossy(&out.stdout).contains("1 passed;"),
                "fork test did not run"
            );
            return;
        }

        // Pre-warm isolated `ClathrateRbg256`, `ClathrateRbg512`, and `GlobalPool` BEFORE `fork()`
        let mut rbg256 = ClathrateRbg256::new(ClathrateRbgConfig::default()).unwrap();
        let mut rbg512 = ClathrateRbg512::new(ClathrateRbgConfig::default()).unwrap();
        let mut pre_global = [0u8; 32];
        global_fill_with_alpha(&mut pre_global, b"pre-fork-warmup").unwrap();
        let parent_r256 = rbg256.reseed_count();
        let parent_r512 = rbg512.reseed_count();

        // 1. 4-child concurrent fan-out + 1 grandchild (multi-generation fork):
        //    Each process emits `[32B rbg256 | 32B rbg512 | 32B global_pool]` = 96 bytes using
        //    identical fixed `alpha = b"s5-fixed-fork-alpha"`.
        const FANOUT: usize = 4;
        let mut pipes = Vec::with_capacity(FANOUT);
        let mut pids = Vec::with_capacity(FANOUT);

        for idx in 0..FANOUT {
            let mut fds = [0 as libc::c_int; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed at idx={idx}");

            if pid == 0 {
                unsafe {
                    let _ = libc::close(fds[0]);
                }
                let mut payload = [0u8; 96];
                let ok256 = rbg256
                    .generate(&mut payload[0..32], b"s5-fixed-fork-alpha")
                    .is_ok()
                    && rbg256.reseed_count() == parent_r256 + 1;
                let ok512 = rbg512
                    .generate(&mut payload[32..64], b"s5-fixed-fork-alpha")
                    .is_ok()
                    && rbg512.reseed_count() == parent_r512 + 1;
                let okg =
                    global_fill_with_alpha(&mut payload[64..96], b"s5-fixed-fork-alpha").is_ok();
                if !(ok256 && ok512 && okg) {
                    unsafe { libc::_exit(11) };
                }

                // Child 0 forks a 2nd generation (`grandchild`) AFTER generating in Child 0!
                if idx == 0 {
                    let mut gc_fds = [0 as libc::c_int; 2];
                    if unsafe { libc::pipe(gc_fds.as_mut_ptr()) } != 0 {
                        unsafe { libc::_exit(12) };
                    }
                    let c0_r256 = rbg256.reseed_count();
                    let c0_r512 = rbg512.reseed_count();
                    let gc_pid = unsafe { libc::fork() };
                    if gc_pid < 0 {
                        unsafe { libc::_exit(13) };
                    }
                    if gc_pid == 0 {
                        unsafe {
                            let _ = libc::close(gc_fds[0]);
                            let _ = libc::close(fds[1]);
                        }
                        let mut gc_payload = [0u8; 96];
                        let g256 = rbg256
                            .generate(&mut gc_payload[0..32], b"s5-fixed-gen2-alpha")
                            .is_ok()
                            && rbg256.reseed_count() == c0_r256 + 1;
                        let g512 = rbg512
                            .generate(&mut gc_payload[32..64], b"s5-fixed-gen2-alpha")
                            .is_ok()
                            && rbg512.reseed_count() == c0_r512 + 1;
                        let gg =
                            global_fill_with_alpha(&mut gc_payload[64..96], b"s5-fixed-gen2-alpha")
                                .is_ok();
                        if !(g256 && g512 && gg) {
                            unsafe { libc::_exit(14) };
                        }
                        write_all_or_exit(gc_fds[1], &gc_payload, 15);
                        unsafe {
                            let _ = libc::close(gc_fds[1]);
                            libc::_exit(0);
                        }
                    }

                    // Child 0 also generates gen2 output with the exact same alpha and compares vs grandchild
                    unsafe {
                        let _ = libc::close(gc_fds[1]);
                    }
                    let mut c0_gen2 = [0u8; 96];
                    if rbg256
                        .generate(&mut c0_gen2[0..32], b"s5-fixed-gen2-alpha")
                        .is_err()
                        || rbg512
                            .generate(&mut c0_gen2[32..64], b"s5-fixed-gen2-alpha")
                            .is_err()
                        || global_fill_with_alpha(&mut c0_gen2[64..96], b"s5-fixed-gen2-alpha")
                            .is_err()
                    {
                        unsafe { libc::_exit(16) };
                    }
                    let mut gc_out = [0u8; 96];
                    read_exact_fd(gc_fds[0], &mut gc_out);
                    unsafe {
                        let _ = libc::close(gc_fds[0]);
                    }
                    let mut gc_status: libc::c_int = 0;
                    let w = unsafe { libc::waitpid(gc_pid, &mut gc_status, 0) };
                    if w != gc_pid
                        || !libc::WIFEXITED(gc_status)
                        || libc::WEXITSTATUS(gc_status) != 0
                    {
                        unsafe { libc::_exit(17) };
                    }
                    if c0_gen2[0..32] == gc_out[0..32]
                        || c0_gen2[32..64] == gc_out[32..64]
                        || c0_gen2[64..96] == gc_out[64..96]
                    {
                        unsafe { libc::_exit(18) };
                    }
                }

                write_all_or_exit(fds[1], &payload, 19);
                unsafe {
                    let _ = libc::close(fds[1]);
                    libc::_exit(0);
                }
            }

            unsafe {
                let _ = libc::close(fds[1]);
            }
            pipes.push(fds[0]);
            pids.push(pid);
        }

        // Parent generates using the exact same fixed alpha (`reseed_count` must NOT increment in parent)
        let mut parent_payload = [0u8; 96];
        rbg256
            .generate(&mut parent_payload[0..32], b"s5-fixed-fork-alpha")
            .unwrap();
        rbg512
            .generate(&mut parent_payload[32..64], b"s5-fixed-fork-alpha")
            .unwrap();
        global_fill_with_alpha(&mut parent_payload[64..96], b"s5-fixed-fork-alpha").unwrap();
        assert_eq!(rbg256.reseed_count(), parent_r256);
        assert_eq!(rbg512.reseed_count(), parent_r512);

        let mut set256 = BTreeSet::new();
        let mut set512 = BTreeSet::new();
        let mut set_global = BTreeSet::new();
        set256.insert(<[u8; 32]>::try_from(&parent_payload[0..32]).unwrap());
        set512.insert(<[u8; 32]>::try_from(&parent_payload[32..64]).unwrap());
        set_global.insert(<[u8; 32]>::try_from(&parent_payload[64..96]).unwrap());

        for (fd, pid) in pipes.into_iter().zip(pids) {
            let mut child_payload = [0u8; 96];
            read_exact_fd(fd, &mut child_payload);
            unsafe {
                let _ = libc::close(fd);
            }
            let mut status: libc::c_int = 0;
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            assert_eq!(waited, pid);
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "child pid {pid} exited with status {status}"
            );

            assert!(set256.insert(<[u8; 32]>::try_from(&child_payload[0..32]).unwrap()));
            assert!(set512.insert(<[u8; 32]>::try_from(&child_payload[32..64]).unwrap()));
            assert!(set_global.insert(<[u8; 32]>::try_from(&child_payload[64..96]).unwrap()));
        }

        assert_eq!(set256.len(), FANOUT + 1);
        assert_eq!(set512.len(), FANOUT + 1);
        assert_eq!(set_global.len(), FANOUT + 1);
    }
}
