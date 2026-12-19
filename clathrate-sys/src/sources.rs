// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

use zeroize::Zeroize;

use clathrate_core::{EntropySource, SampleAlphabet, SampleWidth, SourceKind, SourceReadError};

use crate::platform::{OsPlatform, PlatformHooks};

/// OS CSPRNG entropy source (`SYS_getrandom` on Linux/Android, `ProcessPrng`/`BCryptGenRandom`
/// on Windows, `getentropy` on macOS, WASI `random_get`, or WebCrypto `getRandomValues`).
///
/// Conservatively credited at `7,500` millibits (`7.5` bits) per byte.
#[derive(Default)]
pub struct OsEntropySource {
    h_mbit: u32,
}

impl OsEntropySource {
    pub const DEFAULT_MIN_ENTROPY_MBIT: u32 = 7_500;

    #[inline]
    pub const fn new() -> Self {
        Self {
            h_mbit: Self::DEFAULT_MIN_ENTROPY_MBIT,
        }
    }

    #[inline]
    pub const fn with_min_entropy_mbit(h_mbit: u32) -> Self {
        Self { h_mbit }
    }
}

impl EntropySource for OsEntropySource {
    #[inline]
    fn id(&self) -> &'static str {
        "os-csprng"
    }

    #[inline]
    fn kind(&self) -> SourceKind {
        SourceKind::NonPhysical
    }

    #[inline]
    fn alphabet(&self) -> SampleAlphabet {
        SampleAlphabet::NonBinary
    }

    #[inline]
    fn sample_width(&self) -> SampleWidth {
        SampleWidth::U8
    }

    #[inline]
    fn min_entropy_mbit_per_sample(&self) -> u32 {
        self.h_mbit
    }

    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
        if dest.is_empty() {
            return Err(SourceReadError);
        }
        OsPlatform::fill_os_entropy(dest).map_err(|_| {
            dest.zeroize();
            SourceReadError
        })?;
        Ok(dest.len())
    }
}

const JITTER_SCRATCH_WORDS: usize = 512; // 4 KiB
const JITTER_SUBROUNDS: usize = 64;
const JITTER_MEM_HOPS_PER_SUBROUND: usize = 24;

/// Unprivileged CPU execution-timing jitter noise source (`SampleWidth::U64`).
///
/// Each 64-bit sample starts from `fold = 0` and folds 64 potentially correlated timing
/// deltas (`fold = fold.rotate_left(1) ^ delta`). The configured credit is not a measured
/// lower bound on conditional min-entropy.
/// Because `fold` resets to `0` on every sample and injects no pseudo-random whitening across
/// samples, a stuck (`delta == 0`) or constant-step synthetic clock (`delta == const`) yields
/// identical samples and is quarantined by `RCT`. Other deterministic clocks can pass
/// both the timer probe and online health checks.
pub struct CpuJitterSource {
    mem: Box<[u64; JITTER_SCRATCH_WORDS]>,
    mem_cursor: usize,
    h_mbit: u32,
    timer_fn: fn() -> Option<u64>,
}

impl CpuJitterSource {
    pub const DEFAULT_MIN_ENTROPY_MBIT: u32 = 500;

    pub fn new() -> Self {
        Self::with_timer(
            OsPlatform::sample_high_res_timer,
            Self::DEFAULT_MIN_ENTROPY_MBIT,
        )
    }

    pub fn with_min_entropy_mbit(h_mbit: u32) -> Self {
        Self::with_timer(OsPlatform::sample_high_res_timer, h_mbit)
    }

    pub(crate) fn with_timer(timer_fn: fn() -> Option<u64>, h_mbit: u32) -> Self {
        Self {
            mem: Box::new([0x9E37_79B9_7F4A_7C15u64; JITTER_SCRATCH_WORDS]),
            mem_cursor: 0,
            h_mbit,
            timer_fn,
        }
    }

    /// Returns `true` when the active platform exposes an unquantized high-resolution timer.
    #[inline]
    pub fn is_available() -> bool {
        OsPlatform::sample_high_res_timer().is_some()
    }

    #[inline(never)]
    fn harvest_u64_sample(&mut self) -> Result<u64, SourceReadError> {
        let mut fold = 0u64;
        let mut cursor = self.mem_cursor;

        for _ in 0..JITTER_SUBROUNDS {
            let t0 = (self.timer_fn)().ok_or(SourceReadError)?;

            let mut acc = self.mem[cursor & (JITTER_SCRATCH_WORDS - 1)];
            for _ in 0..JITTER_MEM_HOPS_PER_SUBROUND {
                // A 72-byte stride can stay within one cache line on some CPUs.
                cursor = (cursor.wrapping_add(9)) & (JITTER_SCRATCH_WORDS - 1);
                let slot = &mut self.mem[cursor];
                acc = std::hint::black_box(acc.rotate_left(13).wrapping_add(*slot ^ 1));
                *slot = std::hint::black_box(acc);
            }

            let t1 = (self.timer_fn)().ok_or(SourceReadError)?;
            let delta = t1.wrapping_sub(t0);
            fold = fold.rotate_left(1) ^ delta;
        }

        self.mem_cursor = cursor;
        Ok(fold)
    }
}

impl Default for CpuJitterSource {
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for CpuJitterSource {
    fn zeroize(&mut self) {
        self.mem.zeroize();
        self.mem_cursor.zeroize();
    }
}

impl Drop for CpuJitterSource {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl EntropySource for CpuJitterSource {
    #[inline]
    fn id(&self) -> &'static str {
        "cpu-exec-jitter"
    }

    #[inline]
    fn kind(&self) -> SourceKind {
        SourceKind::Physical
    }

    #[inline]
    fn alphabet(&self) -> SampleAlphabet {
        SampleAlphabet::NonBinary
    }

    #[inline]
    fn sample_width(&self) -> SampleWidth {
        SampleWidth::U64
    }

    #[inline]
    fn min_entropy_mbit_per_sample(&self) -> u32 {
        self.h_mbit
    }

    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
        let aligned = (dest.len() / 8) * 8;
        if aligned == 0 {
            return Err(SourceReadError);
        }
        for chunk in dest[..aligned].chunks_exact_mut(8) {
            match self.harvest_u64_sample() {
                Ok(sample) => chunk.copy_from_slice(&sample.to_le_bytes()),
                Err(e) => {
                    dest.zeroize();
                    return Err(e);
                }
            }
        }
        Ok(aligned)
    }
}

/// Optional unprivileged CPU hardware TRNG source (`RDSEED` on x86/x86_64, `RNDRRS` on ARMv8.5-RNG).
///
/// Conservatively credited at `4,000` millibits (`4.0` bits) per 64-bit hardware seed word and
/// continuously gated by SP 800-90B `RCT` and `APT`.
#[derive(Default)]
pub struct CpuHwRngSource {
    h_mbit: u32,
}

impl CpuHwRngSource {
    pub const DEFAULT_MIN_ENTROPY_MBIT: u32 = 4_000;

    #[inline]
    pub const fn new() -> Self {
        Self {
            h_mbit: Self::DEFAULT_MIN_ENTROPY_MBIT,
        }
    }

    #[inline]
    pub const fn with_min_entropy_mbit(h_mbit: u32) -> Self {
        Self { h_mbit }
    }

    pub fn is_available() -> bool {
        let mut probe = 0u64;
        let ok = hw_rng_imp::read_seed_u64(&mut probe);
        probe.zeroize();
        ok
    }
}

impl EntropySource for CpuHwRngSource {
    #[inline]
    fn id(&self) -> &'static str {
        "cpu-hw-rng"
    }

    #[inline]
    fn kind(&self) -> SourceKind {
        SourceKind::Physical
    }

    #[inline]
    fn alphabet(&self) -> SampleAlphabet {
        SampleAlphabet::NonBinary
    }

    #[inline]
    fn sample_width(&self) -> SampleWidth {
        SampleWidth::U64
    }

    #[inline]
    fn min_entropy_mbit_per_sample(&self) -> u32 {
        self.h_mbit
    }

    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
        let aligned = (dest.len() / 8) * 8;
        if aligned == 0 {
            return Err(SourceReadError);
        }
        let mut word = 0u64;
        for chunk in dest[..aligned].chunks_exact_mut(8) {
            if !hw_rng_imp::read_seed_u64(&mut word) {
                word.zeroize();
                dest.zeroize();
                return Err(SourceReadError);
            }
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        word.zeroize();
        Ok(aligned)
    }
}

#[cfg(target_arch = "x86_64")]
mod hw_rng_imp {
    const RDSEED_RETRIES: usize = 1024;

    #[target_feature(enable = "rdseed")]
    unsafe fn rdseed64_retry(out: &mut u64) -> bool {
        for _ in 0..RDSEED_RETRIES {
            let mut val = 0u64;
            if core::arch::x86_64::_rdseed64_step(&mut val) == 1 {
                *out = val;
                return true;
            }
            core::arch::x86_64::_mm_pause();
        }
        false
    }

    pub(super) fn read_seed_u64(out: &mut u64) -> bool {
        if !std::arch::is_x86_feature_detected!("rdseed") {
            return false;
        }
        unsafe { rdseed64_retry(out) }
    }
}

#[cfg(target_arch = "x86")]
mod hw_rng_imp {
    const RDSEED_RETRIES: usize = 1024;

    #[target_feature(enable = "rdseed")]
    unsafe fn rdseed32_pair_retry(out: &mut u64) -> bool {
        let mut lo = 0u32;
        let mut hi = 0u32;
        let mut ok_lo = false;
        for _ in 0..RDSEED_RETRIES {
            if core::arch::x86::_rdseed32_step(&mut lo) == 1 {
                ok_lo = true;
                break;
            }
            core::arch::x86::_mm_pause();
        }
        if !ok_lo {
            return false;
        }
        for _ in 0..RDSEED_RETRIES {
            if core::arch::x86::_rdseed32_step(&mut hi) == 1 {
                *out = (lo as u64) | ((hi as u64) << 32);
                return true;
            }
            core::arch::x86::_mm_pause();
        }
        false
    }

    pub(super) fn read_seed_u64(out: &mut u64) -> bool {
        if !std::arch::is_x86_feature_detected!("rdseed") {
            return false;
        }
        unsafe { rdseed32_pair_retry(out) }
    }
}

#[cfg(target_arch = "aarch64")]
mod hw_rng_imp {
    const RNDRRS_RETRIES: usize = 1024;

    #[inline(never)]
    unsafe fn rndrrs_retry(out: &mut u64) -> bool {
        for _ in 0..RNDRRS_RETRIES {
            let val: u64;
            let ok: u32;
            // S3_3_C2_C4_1 is the architectural encoding of RNDRRS (FEAT_RNG).
            // Sets NZCV = 0b0000 (Z=0 -> NE) on fresh hardware reseed success.
            unsafe {
                core::arch::asm!(
                    "mrs {val}, s3_3_c2_c4_1",
                    "cset {ok:w}, ne",
                    val = out(reg) val,
                    ok = out(reg) ok,
                    options(nomem, nostack),
                );
            }
            if ok != 0 {
                *out = val;
                return true;
            }
            unsafe {
                core::arch::asm!("yield", options(nomem, nostack));
            }
        }
        false
    }

    pub(super) fn read_seed_u64(out: &mut u64) -> bool {
        if !std::arch::is_aarch64_feature_detected!("rand") {
            return false;
        }
        unsafe { rndrrs_retry(out) }
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
mod hw_rng_imp {
    pub(super) fn read_seed_u64(_out: &mut u64) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clathrate_core::{HealthError, HealthFailureReason, MonitoredSource, SeedSource};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SYNTHETIC_CLOCK: AtomicU64 = AtomicU64::new(1000);

    fn constant_step_clock() -> Option<u64> {
        // Constant +5 increment on every call -> zero physical timing variance
        Some(SYNTHETIC_CLOCK.fetch_add(5, Ordering::Relaxed))
    }

    #[test]
    fn cpu_jitter_quarantines_synthetic_constant_step_clock() {
        let fake_jitter = CpuJitterSource::with_timer(constant_step_clock, 500);
        let mut monitored = MonitoredSource::with_standard_health(fake_jitter).unwrap();

        let err = monitored.ensure_healthy().unwrap_err();
        assert_eq!(
            err,
            HealthError::SourceQuarantined {
                source_id: "cpu-exec-jitter",
                reason: HealthFailureReason::StartupFailed,
            }
        );
    }

    #[test]
    fn live_os_and_cpu_jitter_sources_pass_sp800_90b_startup() {
        let mut os_mon = MonitoredSource::with_standard_health(OsEntropySource::new()).unwrap();
        os_mon.ensure_healthy().unwrap();
        let mut buf = [0u8; 64];
        let (n, mbit) = os_mon.pull_healthy_batch(&mut buf).unwrap();
        assert_eq!(n, 64);
        assert_eq!(mbit, 64 * 7_500);

        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        assert!(
            CpuJitterSource::is_available(),
            "native OS high-res timer must pass granularity probe"
        );

        if CpuJitterSource::is_available() {
            let mut jitter_mon =
                MonitoredSource::with_standard_health(CpuJitterSource::new()).unwrap();
            jitter_mon.ensure_healthy().unwrap();
            let (jn, jmbit) = jitter_mon.pull_healthy_batch(&mut buf).unwrap();
            assert_eq!(jn, 64);
            assert_eq!(jmbit, 8 * 500);
        }
    }

    static RATIONAL_CALL_IDX: AtomicU64 = AtomicU64::new(0);
    static MOD25_CALL_IDX: AtomicU64 = AtomicU64::new(0);
    static MOD25_TICKS: AtomicU64 = AtomicU64::new(0);

    fn rational_33_100_clock() -> Option<u64> {
        let k = RATIONAL_CALL_IDX.fetch_add(1, Ordering::Relaxed);
        Some((k * 33) / 100)
    }

    const fn mod25_step(idx: u64) -> u64 {
        let j = idx % 25;
        1 + ((7 * j) % 3) + if j % 5 == 4 { 1 } else { 0 }
    }

    fn modulated_period25_clock() -> Option<u64> {
        let idx = MOD25_CALL_IDX.fetch_add(1, Ordering::Relaxed);
        let step = mod25_step(idx);
        Some(MOD25_TICKS.fetch_add(step, Ordering::Relaxed))
    }

    #[test]
    fn deterministic_clocks_against_production_granularity_and_health_monitor() {
        use std::collections::BTreeSet;

        // 1. Pure call-count rational clock `floor(33 * k / 100)` produces deltas in `{0, 1}` only:
        //    production `probe_timer_granularity` skips `delta == 0` and sees only `delta == 1`
        //    (`distinct_deltas == 1 < 4` -> REJECTED), whereas `Sp90bHealthMonitor` alone (if
        //    `with_timer` bypasses granularity) sees 25 periodic words with 0 alarms.
        RATIONAL_CALL_IDX.store(0, Ordering::Relaxed);
        assert!(
            !crate::platform::probe_timer_granularity(rational_33_100_clock),
            "pure {{0, 1}}-delta rational clock must be rejected by probe_timer_granularity"
        );

        RATIONAL_CALL_IDX.store(0, Ordering::Relaxed);
        let mut rat_mon = MonitoredSource::with_standard_health(CpuJitterSource::with_timer(
            rational_33_100_clock,
            500,
        ))
        .unwrap();
        rat_mon.ensure_healthy().unwrap();

        // 2. Single identical deterministic clock `modulated_period25_clock` (`H_infty = 0`,
        //    period-25 positive step schedule): passes BOTH production `probe_timer_granularity`
        //    AND production `CpuJitterSource::harvest_u64_sample` + `MonitoredSource` with 0 alarms.
        MOD25_CALL_IDX.store(0, Ordering::Relaxed);
        MOD25_TICKS.store(0, Ordering::Relaxed);
        assert!(
            crate::platform::probe_timer_granularity(modulated_period25_clock),
            "modulated period-25 deterministic clock passes production probe_timer_granularity"
        );

        // Continue with the exact same `modulated_period25_clock` function pointer into production harvesting
        let mut mod_mon = MonitoredSource::with_standard_health(CpuJitterSource::with_timer(
            modulated_period25_clock,
            500,
        ))
        .unwrap();
        mod_mon.ensure_healthy().unwrap();

        let mut words = Vec::with_capacity(200);
        let mut distinct = BTreeSet::new();
        let mut batch = [0u8; 64];
        for _ in 0..25 {
            let (n, mbit) = mod_mon.pull_healthy_batch(&mut batch).unwrap();
            assert_eq!((n, mbit), (64, 8 * 500));
            for chunk in batch.chunks_exact(8) {
                let w = u64::from_le_bytes(chunk.try_into().unwrap());
                distinct.insert(w);
                words.push(w);
            }
        }
        assert_eq!(distinct.len(), 25);
        for i in 25..words.len() {
            assert_eq!(words[i], words[i - 25]);
        }
    }
}
