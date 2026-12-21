// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

//! Companion Valgrind Memcheck ("Timecop") secret-poisoning suite for `SIDE-01` / `#7`.
//!
//! Covers the raw-entropy conditioning and state-machine paths not reachable from the C
//! `clathrate.h` surface alone:
//! 1. `Sha3_512` (`KeccakSponge<72, 0x06>`) across exact 72-byte rate boundaries and `Zeroize`.
//! 2. `EntropyAccumulator` canonical source framing (`0xA5 || idx || kind || id || raw`),
//!    single-block `64 B` (`XDRBG-256`) conditioning, and 2-block counter-mode `128 B`
//!    (`XDRBG-512`, `fork_state()`) conditioning with `UNDEFINED` raw source frames and zero
//!    intermediate declassification.
//! 3. `Xdrbg256` and `Xdrbg512` `instantiate`, `reseed`, `seed_or_reseed`, `0`-byte ratchet
//!    `generate(&mut [], alpha)`, multi-chunk `generate` (`700 B > 2 * MAX_CHUNK`), and `Drop`
//!    `Zeroize` with poisoned `seed` and poisoned `alpha` (`0..=84 B`).
//! 4. End-to-end `MonitoredSource<S>` -> `EntropyAccumulator` -> vaulted `ClathrateRbg256` and
//!    `ClathrateRbg512` (`SecurePageBox`) across initial `instantiate`, `reseed_with_alpha`,
//!    `generate`, `generate_pr`, `try_u64`, `try_f64_01`, and `Drop`, documenting the explicit
//!    SP 800-90B health-monitor (`RCT`/`APT`) sample-equality declassification boundary.
//!
//! Under standard `cargo test` (without `--cfg clathrate_valgrind_timecop`), `mark_undefined`
//! and `mark_defined` compile to `std::hint::black_box` barriers so all targets/OSes exercise
//! the harness. In Linux CI (`valgrind-timecop`), this test is compiled with
//! `--cfg clathrate_valgrind_timecop` linked against `valgrind_timecop.c`
//! (`-DCLATHRATE_TIMECOP_HOOKS_ONLY`) and executed under
//! `valgrind --tool=memcheck --track-origins=yes --error-exitcode=1`.

#![allow(unexpected_cfgs)]

use std::hint::black_box;
use zeroize::Zeroize;

use clathrate::core_rbg::{
    EntropyAccumulator, EntropySource, HealthError, HealthState, MAX_ALPHA_BYTES, MonitoredSource,
    QuorumPolicy, SampleAlphabet, SampleWidth, SeedSource, Sha3_512, SourceKind, SourceReadError,
    XDRBG256_INIT_TARGET_MBIT, XDRBG512_INIT_TARGET_MBIT, Xdrbg256, Xdrbg512,
    instantiate_xdrbg256_from_sources, instantiate_xdrbg512_from_sources,
    reseed_xdrbg256_from_sources, reseed_xdrbg512_from_sources,
};
use clathrate::sys::{ClathrateRbg256, ClathrateRbg512, ClathrateRbgConfig, LockPolicy, RbgRngExt};

#[cfg(clathrate_valgrind_timecop)]
mod memcheck {
    unsafe extern "C" {
        fn clathrate_timecop_mark_undefined(ptr: *mut u8, len: usize);
        fn clathrate_timecop_mark_defined(ptr: *const u8, len: usize);
        fn clathrate_timecop_running_on_valgrind() -> u32;
    }

    #[inline]
    pub fn mark_undefined(buf: &mut [u8]) {
        if !buf.is_empty() {
            unsafe {
                clathrate_timecop_mark_undefined(buf.as_mut_ptr(), buf.len());
            }
        }
    }

    #[inline]
    pub fn mark_defined(buf: &[u8]) {
        if !buf.is_empty() {
            unsafe {
                clathrate_timecop_mark_defined(buf.as_ptr(), buf.len());
            }
        }
    }

    #[inline]
    pub fn mark_scalar_defined<T>(val: &T) {
        let size = core::mem::size_of::<T>();
        if size > 0 {
            unsafe {
                clathrate_timecop_mark_defined((val as *const T).cast::<u8>(), size);
            }
        }
    }

    #[inline]
    pub fn assert_valgrind_active_if_required() {
        if std::env::var("CLATHRATE_REQUIRE_VALGRIND").as_deref() == Ok("1") {
            let depth = unsafe { clathrate_timecop_running_on_valgrind() };
            assert!(
                depth > 0,
                "CLATHRATE_REQUIRE_VALGRIND=1 set, but binary is not executing under Valgrind Memcheck"
            );
        }
    }
}

#[cfg(not(clathrate_valgrind_timecop))]
mod memcheck {
    use std::hint::black_box;

    #[inline]
    pub fn mark_undefined(buf: &mut [u8]) {
        black_box(buf);
    }

    #[inline]
    pub fn mark_defined(buf: &[u8]) {
        black_box(buf);
    }

    #[inline]
    pub fn mark_scalar_defined<T>(val: &T) {
        black_box(val);
    }

    #[inline]
    pub fn assert_valgrind_active_if_required() {
        assert_ne!(
            std::env::var("CLATHRATE_REQUIRE_VALGRIND").as_deref(),
            Ok("1"),
            "CLATHRATE_REQUIRE_VALGRIND=1 requires compiling with --cfg clathrate_valgrind_timecop"
        );
    }
}

/// Direct `SeedSource` emitting `VALGRIND_MAKE_MEM_UNDEFINED` raw sample frames with **zero**
/// declassification anywhere in the pipeline. Batch byte count and nominal millibit credit remain
/// public (`DEFINED`), while every raw frame byte absorbed by `EntropyAccumulator` is poisoned.
struct PoisonedRawSeedSource {
    id: &'static str,
    kind: SourceKind,
    batch_bytes: usize,
    mbit_per_byte: u32,
    counter: u64,
}

impl PoisonedRawSeedSource {
    const fn new(
        id: &'static str,
        kind: SourceKind,
        batch_bytes: usize,
        mbit_per_byte: u32,
    ) -> Self {
        Self {
            id,
            kind,
            batch_bytes,
            mbit_per_byte,
            counter: 1,
        }
    }
}

impl SeedSource for PoisonedRawSeedSource {
    fn id(&self) -> &'static str {
        self.id
    }

    fn kind(&self) -> SourceKind {
        self.kind
    }

    fn state(&self) -> HealthState {
        HealthState::Healthy
    }

    fn min_entropy_mbit_per_sample(&self) -> u32 {
        self.mbit_per_byte
    }

    fn ensure_healthy(&mut self) -> Result<(), HealthError> {
        Ok(())
    }

    fn pull_healthy_batch(&mut self, dest: &mut [u8]) -> Result<(usize, u64), HealthError> {
        let n = dest.len().min(self.batch_bytes);
        assert!(n > 0, "destination buffer must be non-empty");
        for slot in &mut dest[..n] {
            self.counter = self
                .counter
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(1);
            *slot = (self.counter >> 32) as u8;
        }
        memcheck::mark_undefined(&mut dest[..n]);
        let credited = (n as u64) * (self.mbit_per_byte as u64);
        Ok((n, credited))
    }
}

/// Synthetic `EntropySource` whose raw U64 samples are marked `UNDEFINED` at creation and
/// explicitly declassified **only** across SP 800-90B `Sp90bHealthMonitor` (`RCT` + `APT`).
///
/// Rationale for explicit declassification boundary (`SIDE-01` / `#7`):
/// NIST SP 800-90B §4.4.1 (`RepetitionCountTest`: `sample == last_sample`) and §4.4.2
/// (`AdaptiveProportionTest`: `sample == anchor`) are continuous online health tests that
/// intentionally branch on consecutive raw-sample equality to surface public health/quarantine
/// errors (`IntermittentFault` / `SourceQuarantined`). Immediately after `MonitoredSource`
/// validates a batch in [`DeclassifiedHealthMonitoredSource::pull_healthy_batch`], the raw batch
/// bytes are re-poisoned as `UNDEFINED` before entering `EntropyAccumulator` (`Sha3_512`).
struct CounterU64EntropySource {
    id: &'static str,
    kind: SourceKind,
    h_mbit: u32,
    state: u64,
}

impl CounterU64EntropySource {
    const fn new(id: &'static str, kind: SourceKind, h_mbit: u32, seed: u64) -> Self {
        Self {
            id,
            kind,
            h_mbit,
            state: seed,
        }
    }
}

impl EntropySource for CounterU64EntropySource {
    fn id(&self) -> &'static str {
        self.id
    }

    fn kind(&self) -> SourceKind {
        self.kind
    }

    fn alphabet(&self) -> SampleAlphabet {
        SampleAlphabet::NonBinary
    }

    fn sample_width(&self) -> SampleWidth {
        SampleWidth::U64
    }

    fn min_entropy_mbit_per_sample(&self) -> u32 {
        self.h_mbit
    }

    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
        let aligned = (dest.len() / 8) * 8;
        if aligned == 0 {
            return Err(SourceReadError);
        }
        for chunk in dest[..aligned].chunks_exact_mut(8) {
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            let word = z ^ (z >> 31);
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        // Raw noise originates poisoned, then is explicitly declassified solely for SP 800-90B
        // RCT/APT sample-equality checks inside `MonitoredSource` before re-poisoning on exit.
        memcheck::mark_undefined(&mut dest[..aligned]);
        memcheck::mark_defined(&dest[..aligned]);
        Ok(aligned)
    }
}

struct DeclassifiedHealthMonitoredSource<S: EntropySource> {
    inner: MonitoredSource<S>,
}

impl<S: EntropySource> DeclassifiedHealthMonitoredSource<S> {
    fn with_standard_health(source: S) -> Result<Self, HealthError> {
        Ok(Self {
            inner: MonitoredSource::with_standard_health(source)?,
        })
    }
}

impl<S: EntropySource> SeedSource for DeclassifiedHealthMonitoredSource<S> {
    fn id(&self) -> &'static str {
        self.inner.id()
    }

    fn kind(&self) -> SourceKind {
        self.inner.kind()
    }

    fn state(&self) -> HealthState {
        self.inner.state()
    }

    fn min_entropy_mbit_per_sample(&self) -> u32 {
        self.inner.min_entropy_mbit_per_sample()
    }

    fn ensure_healthy(&mut self) -> Result<(), HealthError> {
        // `ensure_healthy()` zeroizes and discards its 128-byte startup buffer internally.
        self.inner.ensure_healthy()
    }

    fn pull_healthy_batch(&mut self, dest: &mut [u8]) -> Result<(usize, u64), HealthError> {
        let (n_bytes, credited_mbit) = self.inner.pull_healthy_batch(dest)?;
        // Re-poison validated raw samples immediately after public SP 800-90B RCT/APT checks so
        // `EntropyAccumulator` (`Sha3_512`) and downstream XDRBG state remain secret-tainted.
        memcheck::mark_undefined(&mut dest[..n_bytes]);
        Ok((n_bytes, credited_mbit))
    }
}

#[test]
fn timecop_sha3_512_rate_boundaries_and_zeroize() {
    memcheck::assert_valgrind_active_if_required();

    // Exercise 0 B, sub-rate, exact 72-byte SHA3-512 rate boundary, multi-block, and unaligned.
    for len in [0usize, 1, 71, 72, 73, 144, 200] {
        let mut msg = vec![0xA5u8; len];
        memcheck::mark_undefined(&mut msg);

        let digest_oneshot = Sha3_512::digest(&msg);
        black_box(&digest_oneshot);

        let mut streaming = Sha3_512::new();
        let split = len / 2;
        streaming.update(&msg[..split]);
        streaming.update(&msg[split..]);
        let mut digest_stream = [0u8; Sha3_512::OUTPUT_BYTES];
        streaming.finalize_into(&mut digest_stream);
        black_box(&digest_stream);

        // Zeroize tainted output buffer before declassifying the one-shot vs streaming check.
        let mut zeroize_probe = digest_stream;
        zeroize_probe.zeroize();
        memcheck::mark_defined(&zeroize_probe);
        assert_eq!(zeroize_probe, [0u8; Sha3_512::OUTPUT_BYTES]);

        memcheck::mark_defined(&digest_oneshot);
        memcheck::mark_defined(&digest_stream);
        assert_eq!(digest_oneshot, digest_stream);
        memcheck::mark_defined(&msg);
    }
}

#[test]
fn timecop_direct_xdrbg256_and_xdrbg512_instantiate_reseed_generate() {
    memcheck::assert_valgrind_active_if_required();

    // XDRBG-256: MIN_INIT_SEED = 48 B, MIN_RESEED = 32 B, MAX_CHUNK = 344 B.
    for alpha_len in [0usize, 32, MAX_ALPHA_BYTES] {
        let mut init_seed = [0x11u8; 64];
        let mut reseed_seed = [0x22u8; 48];
        let mut alpha = vec![0x33u8; alpha_len];
        let mut out = [0u8; 700]; // > 2 * 344 B

        memcheck::mark_undefined(&mut init_seed);
        memcheck::mark_undefined(&mut reseed_seed);
        memcheck::mark_undefined(&mut alpha);

        let mut drbg256 = Xdrbg256::new_unseeded();
        assert_eq!(drbg256.instantiate(&init_seed, &alpha), Ok(()));
        assert_eq!(drbg256.reseed(&reseed_seed, &alpha), Ok(()));
        assert_eq!(drbg256.seed_or_reseed(&reseed_seed, &alpha), Ok(()));
        assert_eq!(drbg256.generate(&mut [], &alpha), Ok(()));
        assert_eq!(drbg256.generate(&mut out, &alpha), Ok(()));
        black_box(&out);

        // Drop `drbg256` while `v` is still UNDEFINED to verify constant-time Drop/Zeroize.
        drop(drbg256);

        memcheck::mark_defined(&out);
        memcheck::mark_defined(&init_seed);
        memcheck::mark_defined(&reseed_seed);
        memcheck::mark_defined(&alpha);
    }

    // XDRBG-512: MIN_INIT_SEED = 96 B, MIN_RESEED = 64 B, MAX_CHUNK = 304 B.
    for alpha_len in [0usize, 32, MAX_ALPHA_BYTES] {
        let mut init_seed = [0x44u8; 128];
        let mut reseed_seed = [0x55u8; 96];
        let mut alpha = vec![0x66u8; alpha_len];
        let mut out = [0u8; 700]; // > 2 * 304 B

        memcheck::mark_undefined(&mut init_seed);
        memcheck::mark_undefined(&mut reseed_seed);
        memcheck::mark_undefined(&mut alpha);

        let mut drbg512 = Xdrbg512::new_unseeded();
        assert_eq!(drbg512.seed_or_reseed(&init_seed, &alpha), Ok(()));
        assert_eq!(drbg512.reseed(&reseed_seed, &alpha), Ok(()));
        assert_eq!(drbg512.generate(&mut [], &alpha), Ok(()));
        assert_eq!(drbg512.generate(&mut out, &alpha), Ok(()));
        black_box(&out);

        drop(drbg512);

        memcheck::mark_defined(&out);
        memcheck::mark_defined(&init_seed);
        memcheck::mark_defined(&reseed_seed);
        memcheck::mark_defined(&alpha);
    }
}

#[test]
fn timecop_entropy_accumulator_raw_frames_without_declassification() {
    memcheck::assert_valgrind_active_if_required();

    let policy = QuorumPolicy {
        min_healthy_sources: 2,
        require_physical_source: true,
    };

    // Unaligned batch lengths (29 B and 47 B) cross the 72-byte SHA3-512 rate boundary across
    // multiple rounds without any health-monitor declassification.
    let mut src_non_phys =
        PoisonedRawSeedSource::new("poison-os", SourceKind::NonPhysical, 29, 4_000);
    let mut src_phys = PoisonedRawSeedSource::new("poison-trng", SourceKind::Physical, 47, 4_000);

    // 1. Direct single-block (64 B) and 2-block counter-mode (128 B) EntropyAccumulator output.
    let mut seed64 = [0u8; 64];
    let mut seed128 = [0u8; 128];
    {
        let mut refs: [&mut dyn SeedSource; 2] = [&mut src_non_phys, &mut src_phys];
        let c64 = EntropyAccumulator::collect_conditioned_seed(
            &mut refs,
            XDRBG256_INIT_TARGET_MBIT,
            policy,
            b"TIMECOP-ACC-64",
            &mut seed64,
        )
        .expect("64B conditioned seed collection must succeed");
        assert!(c64 >= XDRBG256_INIT_TARGET_MBIT);

        let c128 = EntropyAccumulator::collect_conditioned_seed(
            &mut refs,
            XDRBG512_INIT_TARGET_MBIT,
            policy,
            b"TIMECOP-ACC-128",
            &mut seed128,
        )
        .expect("128B counter-mode conditioned seed collection must succeed");
        assert!(c128 >= XDRBG512_INIT_TARGET_MBIT);
    }
    black_box(&seed64);
    black_box(&seed128);
    memcheck::mark_defined(&seed64);
    memcheck::mark_defined(&seed128);

    // 2. Full `instantiate_xdrbg*_from_sources` + `reseed_xdrbg*_from_sources` + `generate`.
    let mut alpha = [0x7Au8; MAX_ALPHA_BYTES];
    memcheck::mark_undefined(&mut alpha);

    let mut drbg256 = Xdrbg256::new_unseeded();
    let mut out256 = [0u8; 700];
    {
        let mut refs: [&mut dyn SeedSource; 2] = [&mut src_non_phys, &mut src_phys];
        assert!(instantiate_xdrbg256_from_sources(&mut drbg256, &mut refs, policy, &alpha).is_ok());
        assert!(
            reseed_xdrbg256_from_sources(&mut drbg256, &mut refs, policy, &alpha[..40]).is_ok()
        );
    }
    assert_eq!(drbg256.generate(&mut out256, &alpha), Ok(()));
    black_box(&out256);
    drop(drbg256);

    let mut drbg512 = Xdrbg512::new_unseeded();
    let mut out512 = [0u8; 700];
    {
        let mut refs: [&mut dyn SeedSource; 2] = [&mut src_non_phys, &mut src_phys];
        assert!(instantiate_xdrbg512_from_sources(&mut drbg512, &mut refs, policy, &alpha).is_ok());
        assert!(
            reseed_xdrbg512_from_sources(&mut drbg512, &mut refs, policy, &alpha[..40]).is_ok()
        );
    }
    assert_eq!(drbg512.generate(&mut out512, &alpha), Ok(()));
    black_box(&out512);
    drop(drbg512);

    memcheck::mark_defined(&out256);
    memcheck::mark_defined(&out512);
    memcheck::mark_defined(&alpha);
}

#[test]
fn timecop_monitored_sources_and_vaulted_rbg_engines() {
    memcheck::assert_valgrind_active_if_required();

    // 1. Standalone `MonitoredSource` -> `EntropyAccumulator` with explicit RCT/APT declassification.
    let mut mon_a = DeclassifiedHealthMonitoredSource::with_standard_health(
        CounterU64EntropySource::new("mon-nonphys", SourceKind::NonPhysical, 16_000, 1),
    )
    .expect("valid health config");
    let mut mon_b = DeclassifiedHealthMonitoredSource::with_standard_health(
        CounterU64EntropySource::new("mon-phys", SourceKind::Physical, 16_000, 2),
    )
    .expect("valid health config");

    let policy = QuorumPolicy {
        min_healthy_sources: 2,
        require_physical_source: true,
    };
    let mut alpha = [0x5Cu8; 64];
    memcheck::mark_undefined(&mut alpha);

    let mut drbg512 = Xdrbg512::new_unseeded();
    let mut out512 = [0u8; 700];
    {
        let mut refs: [&mut dyn SeedSource; 2] = [&mut mon_a, &mut mon_b];
        assert!(instantiate_xdrbg512_from_sources(&mut drbg512, &mut refs, policy, &alpha).is_ok());
        assert!(reseed_xdrbg512_from_sources(&mut drbg512, &mut refs, policy, &alpha).is_ok());
    }
    assert_eq!(drbg512.generate(&mut out512, &alpha), Ok(()));
    black_box(&out512);
    drop(drbg512);
    memcheck::mark_defined(&out512);

    // 2. Vaulted `ClathrateRbg256` & `ClathrateRbg512` (`SecurePageBox`) with attached poisoned
    //    `MonitoredSource`: Round 0 of `EntropyAccumulator::collect_conditioned_seed` absorbs a
    //    batch from every healthy source, poisoning the entire conditioner sponge and vaulted DRBG.
    let cfg = ClathrateRbgConfig {
        lock_policy: LockPolicy::BestEffort,
        quorum: policy,
        ..ClathrateRbgConfig::default()
    };

    let mut rbg256 = ClathrateRbg256::new_lazy(cfg).expect("lazy vault 256 allocation");
    rbg256
        .add_seed_source(Box::new(
            DeclassifiedHealthMonitoredSource::with_standard_health(CounterU64EntropySource::new(
                "vault-poison-256",
                SourceKind::Physical,
                8_000,
                0x1234_5678,
            ))
            .expect("valid health config"),
        ))
        .expect("attach custom source 256");

    assert!(rbg256.reseed_with_alpha(&alpha).is_ok()); // initial instantiate inside SecurePageBox
    assert!(rbg256.reseed_with_alpha(&alpha).is_ok()); // subsequent reseed inside SecurePageBox
    let mut vault_out256 = [0u8; 700];
    assert_eq!(rbg256.generate(&mut vault_out256, &alpha), Ok(()));
    assert_eq!(rbg256.generate_pr(&mut vault_out256, &alpha[..32]), Ok(()));
    let w256 = rbg256.try_u64().expect("try_u64 on tainted rbg256");
    memcheck::mark_scalar_defined(&w256);
    let f256 = rbg256.try_f64_01().expect("try_f64_01 on tainted rbg256");
    memcheck::mark_scalar_defined(&f256);
    assert!((0.0..1.0).contains(&f256));
    drop(rbg256);

    let mut rbg512 = ClathrateRbg512::new_lazy(cfg).expect("lazy vault 512 allocation");
    rbg512
        .add_seed_source(Box::new(
            DeclassifiedHealthMonitoredSource::with_standard_health(CounterU64EntropySource::new(
                "vault-poison-512",
                SourceKind::Physical,
                8_000,
                0x8765_4321,
            ))
            .expect("valid health config"),
        ))
        .expect("attach custom source 512");

    assert!(rbg512.reseed_with_alpha(&alpha).is_ok()); // initial 2-block instantiate in SecurePageBox
    assert!(rbg512.reseed_with_alpha(&alpha).is_ok()); // subsequent reseed in SecurePageBox
    let mut vault_out512 = [0u8; 700];
    assert_eq!(rbg512.generate(&mut vault_out512, &alpha), Ok(()));
    assert_eq!(rbg512.generate_pr(&mut vault_out512, &alpha[..32]), Ok(()));
    let w512 = rbg512.try_u64().expect("try_u64 on tainted rbg512");
    memcheck::mark_scalar_defined(&w512);
    let f512 = rbg512.try_f64_01().expect("try_f64_01 on tainted rbg512");
    memcheck::mark_scalar_defined(&f512);
    assert!((0.0..1.0).contains(&f512));
    drop(rbg512);

    memcheck::mark_defined(&vault_out256);
    memcheck::mark_defined(&vault_out512);
    memcheck::mark_defined(&alpha);
}
