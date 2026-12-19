// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

use core::fmt;
use zeroize::Zeroize;

use crate::{Sha3_512, Xdrbg256, Xdrbg512, XdrbgError};

pub const MIN_STARTUP_SAMPLES: usize = 1024;
pub const APT_WINDOW_BINARY: usize = 1024;
pub const APT_WINDOW_NON_BINARY: usize = 512;
pub const MAX_ACCUMULATOR_SOURCES: usize = 16;

pub const XDRBG256_INIT_TARGET_MBIT: u64 = 384_000;
pub const XDRBG256_RESEED_TARGET_MBIT: u64 = 320_000;
pub const XDRBG512_INIT_TARGET_MBIT: u64 = 768_000;
pub const XDRBG512_RESEED_TARGET_MBIT: u64 = 576_000;

const MAX_PULL_ROUNDS: usize = 4096;
const MAX_COLLECTION_RESTARTS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    Physical,
    NonPhysical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleAlphabet {
    Binary,
    NonBinary,
}

impl SampleAlphabet {
    #[inline]
    pub const fn window_size(self) -> usize {
        match self {
            Self::Binary => APT_WINDOW_BINARY,
            Self::NonBinary => APT_WINDOW_NON_BINARY,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleWidth {
    U8 = 1,
    U16 = 2,
    U32 = 4,
    U64 = 8,
}

impl SampleWidth {
    #[inline]
    pub const fn bytes(self) -> usize {
        self as usize
    }

    #[inline]
    pub const fn max_entropy_mbit(self) -> u32 {
        (self as u32) * 8_000
    }

    #[inline]
    fn decode_le(self, chunk: &[u8]) -> u64 {
        match self {
            Self::U8 => chunk[0] as u64,
            Self::U16 => u16::from_le_bytes([chunk[0], chunk[1]]) as u64,
            Self::U32 => u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64,
            Self::U64 => u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthFailureReason {
    StartupFailed,
    RctPermanent,
    AptPermanent,
    RetryLimitExceeded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthState {
    Startup {
        consecutive_ok: usize,
    },
    Healthy,
    Recovering {
        consecutive_ok: usize,
        intermittent_strikes: u32,
    },
    Quarantined(HealthFailureReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthError {
    InvalidConfig(&'static str),
    SourceReadFailed {
        source_id: &'static str,
    },
    UnalignedSampleRead {
        source_id: &'static str,
        read_bytes: usize,
        width: usize,
    },
    IntermittentFault {
        source_id: &'static str,
    },
    SourceQuarantined {
        source_id: &'static str,
        reason: HealthFailureReason,
    },
    TooManySources {
        count: usize,
        max: usize,
    },
    QuorumNotMet {
        healthy_contributors: usize,
        min_required: usize,
    },
    PhysicalSourceRequired,
    InsufficientEntropy {
        collected_mbit: u64,
        required_mbit: u64,
    },
    Drbg(XdrbgError),
}

impl From<XdrbgError> for HealthError {
    fn from(err: XdrbgError) -> Self {
        Self::Drbg(err)
    }
}

impl fmt::Display for HealthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for HealthError {}

const fn ln2_q64() -> u128 {
    let mut term: u128 = ((1u128 << 64) / 3) * 2;
    let mut sum: u128 = term;
    let mut k: u128 = 1;
    while k < 44 {
        term /= 9;
        if term == 0 {
            break;
        }
        sum += term / (2 * k + 1);
        k += 1;
    }
    sum
}

const LN2_Q64: u128 = ln2_q64();

const fn pow2_neg_q38(h_mbit: u32) -> u128 {
    let h_capped = if h_mbit > 24_000 { 24_000 } else { h_mbit };
    let q = h_capped / 1_000;
    let r = (h_capped % 1_000) as u128;

    let x_q60 = ((LN2_Q64 * r) / 1_000) >> 4;
    let one_q60: u128 = 1u128 << 60;

    let mut term = one_q60;
    let mut acc: i128 = one_q60 as i128;
    let mut i: u128 = 1;
    while i <= 18 {
        term = ((term * x_q60) >> 60) / i;
        if term == 0 {
            break;
        }
        if (i & 1) == 1 {
            acc -= term as i128;
        } else {
            acc += term as i128;
        }
        i += 1;
    }

    let shift = 22 + q;
    let rounded = (acc as u128) + (1u128 << (shift - 1));
    let p = rounded >> shift;
    if p == 0 { 1 } else { p }
}

/// Computes the NIST SP 800-90B §4.4.1 Repetition Count Test cutoff:
/// `C = 1 + ceil(alpha_exp / H)`.
pub const fn compute_rct_cutoff(h_mbit: u32, alpha_exp: u32) -> usize {
    assert!(h_mbit > 0 && alpha_exp > 0 && alpha_exp <= 64);
    let num = (alpha_exp as u64) * 1_000;
    let den = h_mbit as u64;
    let ceil_div = num.div_ceil(den);
    (1 + ceil_div) as usize
}

/// Computes the NIST SP 800-90B §4.4.2 Adaptive Proportion Test cutoff
/// (`1 + CRITBINOM(W, 2^-H, 1 - 2^-alpha_exp)`) using exact integer fixed-point weights.
pub const fn compute_apt_cutoff(window: usize, h_mbit: u32, alpha_exp: u32) -> usize {
    assert!(window > 1 && window <= APT_WINDOW_BINARY);
    assert!(h_mbit > 0 && alpha_exp > 0 && alpha_exp <= 64);

    const P_ONE: u128 = 1u128 << 38;
    const W_PEAK: u128 = 1u128 << 78;

    let mut p_q38 = pow2_neg_q38(h_mbit);
    if p_q38 >= P_ONE {
        p_q38 = P_ONE - 1;
    }
    let q_q38 = P_ONE - p_q38;

    let mut mode = (((window as u128 + 1) * p_q38) >> 38) as usize;
    if mode > window {
        mode = window;
    }

    let mut weights = [0u128; APT_WINDOW_BINARY + 1];
    weights[mode] = W_PEAK;

    let mut j = mode;
    while j > 0 {
        let num = weights[j] * (j as u128) * q_q38;
        let den = ((window - j + 1) as u128) * p_q38;
        let w_prev = (num + (den / 2)) / den;
        #[cfg(test)]
        {
            assert!(num + den / 2 < 1 << 125);
            assert!(w_prev <= weights[j]);
        }
        weights[j - 1] = w_prev;
        if w_prev == 0 {
            break;
        }
        j -= 1;
    }

    let mut j = mode;
    while j < window {
        let num = weights[j] * ((window - j) as u128) * p_q38;
        let den = ((j + 1) as u128) * q_q38;
        let w_next = (num + (den / 2)) / den;
        #[cfg(test)]
        {
            assert!(num + den / 2 < 1 << 125);
            assert!(w_next <= weights[j]);
        }
        weights[j + 1] = w_next;
        if w_next == 0 {
            break;
        }
        j += 1;
    }

    let mut total: u128 = 0;
    let mut idx = 0;
    while idx <= window {
        total += weights[idx];
        idx += 1;
    }

    let mut tail_sum: u128 = 0;
    let mut best_k: usize = window;
    let max_shiftable = u128::MAX >> alpha_exp;

    let mut k = window;
    while k > 0 {
        let cand_k = k - 1;
        tail_sum += weights[k];
        if tail_sum <= max_shiftable && (tail_sum << alpha_exp) <= total {
            best_k = cand_k;
        } else {
            break;
        }
        k -= 1;
    }

    let cutoff = 1 + best_k;
    if cutoff < 2 {
        2
    } else if cutoff > window {
        window
    } else {
        cutoff
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FaultTier {
    Intermittent,
    OngoingStuckRun,
    Permanent,
}

#[derive(Clone, Copy, Debug)]
pub struct HealthConfig {
    pub alphabet: SampleAlphabet,
    pub startup_samples: usize,
    pub rct_intermittent_cutoff: usize,
    pub rct_permanent_cutoff: usize,
    pub apt_intermittent_cutoff: usize,
    pub apt_permanent_cutoff: usize,
    pub max_intermittent_strikes: u32,
}

impl HealthConfig {
    pub fn build(
        alphabet: SampleAlphabet,
        width: SampleWidth,
        h_mbit: u32,
        alpha_intermittent_exp: u32,
        alpha_permanent_exp: u32,
        startup_samples: usize,
        max_intermittent_strikes: u32,
    ) -> Result<Self, HealthError> {
        if h_mbit > width.max_entropy_mbit() {
            return Err(HealthError::InvalidConfig(
                "assessed min-entropy exceeds physical bit width of sample",
            ));
        }
        if alphabet == SampleAlphabet::Binary && h_mbit > 1_000 {
            return Err(HealthError::InvalidConfig(
                "binary source min-entropy cannot exceed 1000 millibits/sample",
            ));
        }
        if alpha_intermittent_exp == 0
            || alpha_permanent_exp < alpha_intermittent_exp
            || alpha_permanent_exp > 64
        {
            return Err(HealthError::InvalidConfig(
                "require 1 <= alpha_intermittent_exp <= alpha_permanent_exp <= 64",
            ));
        }
        let window = alphabet.window_size();
        if startup_samples < MIN_STARTUP_SAMPLES || startup_samples < window {
            return Err(HealthError::InvalidConfig(
                "SP 800-90B §4.3 startup_samples must be at least 1024",
            ));
        }

        let effective_h = if h_mbit == 0 { 250 } else { h_mbit };
        Ok(Self {
            alphabet,
            startup_samples,
            rct_intermittent_cutoff: compute_rct_cutoff(effective_h, alpha_intermittent_exp),
            rct_permanent_cutoff: compute_rct_cutoff(effective_h, alpha_permanent_exp),
            apt_intermittent_cutoff: compute_apt_cutoff(
                window,
                effective_h,
                alpha_intermittent_exp,
            ),
            apt_permanent_cutoff: compute_apt_cutoff(window, effective_h, alpha_permanent_exp),
            max_intermittent_strikes,
        })
    }

    pub fn standard(
        alphabet: SampleAlphabet,
        width: SampleWidth,
        h_mbit: u32,
    ) -> Result<Self, HealthError> {
        Self::build(alphabet, width, h_mbit, 20, 50, MIN_STARTUP_SAMPLES, 3)
    }
}

pub struct RepetitionCountTest {
    intermittent_cutoff: usize,
    permanent_cutoff: usize,
    last_sample: u64,
    repeat_count: usize,
}

impl RepetitionCountTest {
    pub const fn new(intermittent_cutoff: usize, permanent_cutoff: usize) -> Self {
        Self {
            intermittent_cutoff,
            permanent_cutoff,
            last_sample: 0,
            repeat_count: 0,
        }
    }

    #[inline]
    pub(crate) fn observe(&mut self, sample: u64) -> Result<(), FaultTier> {
        if self.repeat_count == 0 {
            self.last_sample = sample;
            self.repeat_count = 1;
            return Ok(());
        }

        if sample == self.last_sample {
            self.repeat_count += 1;
            if self.repeat_count >= self.permanent_cutoff {
                return Err(FaultTier::Permanent);
            }
            if self.repeat_count == self.intermittent_cutoff {
                return Err(FaultTier::Intermittent);
            }
            if self.repeat_count > self.intermittent_cutoff {
                return Err(FaultTier::OngoingStuckRun);
            }
        } else {
            self.last_sample = sample;
            self.repeat_count = 1;
        }
        Ok(())
    }
}

impl Zeroize for RepetitionCountTest {
    fn zeroize(&mut self) {
        self.last_sample.zeroize();
        self.repeat_count.zeroize();
    }
}

impl Drop for RepetitionCountTest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// NIST SP 800-90B §4.4.2 Adaptive Proportion Test with immediate mid-window fault signaling.
///
/// Signals an intermittent fault ([`HealthError::IntermittentFault`]) on the exact sample where
/// `matches == intermittent_cutoff`
/// so degraded mid-window batches are immediately rejected and zeroized, while keeping the window
/// active (`OngoingStuckRun` on subsequent matches) so a dead source still reaches `permanent_cutoff`.
pub struct AdaptiveProportionTest {
    window_size: usize,
    intermittent_cutoff: usize,
    permanent_cutoff: usize,
    anchor: u64,
    matches: usize,
    window_pos: usize,
    intermittent_tripped_in_window: bool,
}

impl AdaptiveProportionTest {
    pub const fn new(
        window_size: usize,
        intermittent_cutoff: usize,
        permanent_cutoff: usize,
    ) -> Self {
        Self {
            window_size,
            intermittent_cutoff,
            permanent_cutoff,
            anchor: 0,
            matches: 0,
            window_pos: 0,
            intermittent_tripped_in_window: false,
        }
    }

    #[inline]
    pub(crate) fn observe(&mut self, sample: u64) -> Result<(), FaultTier> {
        if self.window_pos == 0 {
            self.anchor = sample;
            self.matches = 1;
            self.window_pos = 1;
            self.intermittent_tripped_in_window = false;
            return Ok(());
        }

        self.window_pos += 1;
        let mut fault = None;

        if sample == self.anchor {
            self.matches += 1;
            if self.matches >= self.permanent_cutoff {
                self.zeroize();
                return Err(FaultTier::Permanent);
            }
            if self.matches >= self.intermittent_cutoff {
                if !self.intermittent_tripped_in_window {
                    self.intermittent_tripped_in_window = true;
                    fault = Some(FaultTier::Intermittent);
                } else {
                    fault = Some(FaultTier::OngoingStuckRun);
                }
            }
        }

        if self.window_pos >= self.window_size {
            self.zeroize();
        }

        match fault {
            Some(tier) => Err(tier),
            None => Ok(()),
        }
    }
}

impl Zeroize for AdaptiveProportionTest {
    fn zeroize(&mut self) {
        self.anchor.zeroize();
        self.matches.zeroize();
        self.window_pos.zeroize();
        self.intermittent_tripped_in_window.zeroize();
    }
}

impl Drop for AdaptiveProportionTest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

pub struct Sp90bHealthMonitor {
    config: HealthConfig,
    rct: RepetitionCountTest,
    apt: AdaptiveProportionTest,
    state: HealthState,
}

impl Sp90bHealthMonitor {
    pub fn new(config: HealthConfig) -> Self {
        let rct_intermittent = config.rct_intermittent_cutoff.max(2);
        let rct_permanent = config.rct_permanent_cutoff.max(rct_intermittent);
        let apt_intermittent = config.apt_intermittent_cutoff.max(2);
        let apt_permanent = config.apt_permanent_cutoff.max(apt_intermittent);
        Self {
            rct: RepetitionCountTest::new(rct_intermittent, rct_permanent),
            apt: AdaptiveProportionTest::new(
                config.alphabet.window_size(),
                apt_intermittent,
                apt_permanent,
            ),
            config,
            state: HealthState::Startup { consecutive_ok: 0 },
        }
    }

    #[inline]
    pub const fn state(&self) -> HealthState {
        self.state
    }

    #[inline]
    pub const fn is_healthy(&self) -> bool {
        matches!(self.state, HealthState::Healthy)
    }

    #[inline]
    pub const fn is_quarantined(&self) -> bool {
        matches!(self.state, HealthState::Quarantined(_))
    }

    fn latch_quarantine(&mut self, reason: HealthFailureReason) -> HealthFailureReason {
        self.rct.zeroize();
        self.apt.zeroize();
        self.state = HealthState::Quarantined(reason);
        reason
    }

    pub fn observe_sample(
        &mut self,
        sample: u64,
        source_id: &'static str,
    ) -> Result<(), HealthError> {
        if let HealthState::Quarantined(reason) = self.state {
            return Err(HealthError::SourceQuarantined { source_id, reason });
        }

        let rct_res = self.rct.observe(sample);
        let apt_res = self.apt.observe(sample);

        if matches!(self.state, HealthState::Startup { .. })
            && (rct_res.is_err() || apt_res.is_err())
        {
            let reason = self.latch_quarantine(HealthFailureReason::StartupFailed);
            return Err(HealthError::SourceQuarantined { source_id, reason });
        }

        if matches!(rct_res, Err(FaultTier::Permanent)) {
            let reason = self.latch_quarantine(HealthFailureReason::RctPermanent);
            return Err(HealthError::SourceQuarantined { source_id, reason });
        }
        if matches!(apt_res, Err(FaultTier::Permanent)) {
            let reason = self.latch_quarantine(HealthFailureReason::AptPermanent);
            return Err(HealthError::SourceQuarantined { source_id, reason });
        }

        let new_strike = matches!(rct_res, Err(FaultTier::Intermittent))
            || matches!(apt_res, Err(FaultTier::Intermittent));
        let ongoing_run = matches!(rct_res, Err(FaultTier::OngoingStuckRun))
            || matches!(apt_res, Err(FaultTier::OngoingStuckRun));

        if new_strike || ongoing_run {
            let prev_strikes = match self.state {
                HealthState::Recovering {
                    intermittent_strikes,
                    ..
                } => intermittent_strikes,
                _ => 0,
            };
            let strikes = if new_strike {
                prev_strikes.saturating_add(1)
            } else {
                prev_strikes
            };

            if strikes > self.config.max_intermittent_strikes {
                let reason = self.latch_quarantine(HealthFailureReason::RetryLimitExceeded);
                return Err(HealthError::SourceQuarantined { source_id, reason });
            }

            self.state = HealthState::Recovering {
                consecutive_ok: 0,
                intermittent_strikes: strikes,
            };
            return Err(HealthError::IntermittentFault { source_id });
        }

        match self.state {
            HealthState::Startup { consecutive_ok } => {
                let next = consecutive_ok + 1;
                if next >= self.config.startup_samples {
                    self.state = HealthState::Healthy;
                } else {
                    self.state = HealthState::Startup {
                        consecutive_ok: next,
                    };
                }
            }
            HealthState::Recovering {
                consecutive_ok,
                intermittent_strikes,
            } => {
                let next = consecutive_ok + 1;
                if next >= self.config.startup_samples {
                    self.state = HealthState::Healthy;
                } else {
                    self.state = HealthState::Recovering {
                        consecutive_ok: next,
                        intermittent_strikes,
                    };
                }
            }
            HealthState::Healthy => {}
            HealthState::Quarantined(reason) => {
                return Err(HealthError::SourceQuarantined { source_id, reason });
            }
        }
        Ok(())
    }
}

/// Error returned by an [`EntropySource`] when a raw sample read fails or is unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceReadError;

impl fmt::Display for SourceReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("entropy source raw read failed")
    }
}

impl core::error::Error for SourceReadError {}

pub trait EntropySource {
    fn id(&self) -> &'static str;
    fn kind(&self) -> SourceKind;
    fn alphabet(&self) -> SampleAlphabet {
        SampleAlphabet::NonBinary
    }
    fn sample_width(&self) -> SampleWidth {
        SampleWidth::U8
    }
    fn min_entropy_mbit_per_sample(&self) -> u32;
    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError>;
}

pub trait SeedSource {
    fn id(&self) -> &'static str;
    fn kind(&self) -> SourceKind;
    fn state(&self) -> HealthState;
    fn min_entropy_mbit_per_sample(&self) -> u32;
    fn ensure_healthy(&mut self) -> Result<(), HealthError>;
    fn pull_healthy_batch(&mut self, dest: &mut [u8]) -> Result<(usize, u64), HealthError>;
}

pub struct MonitoredSource<S: EntropySource> {
    source: S,
    monitor: Sp90bHealthMonitor,
}

impl<S: EntropySource> MonitoredSource<S> {
    pub fn new(source: S, config: HealthConfig) -> Self {
        Self {
            source,
            monitor: Sp90bHealthMonitor::new(config),
        }
    }

    pub fn with_standard_health(source: S) -> Result<Self, HealthError> {
        let cfg = HealthConfig::standard(
            source.alphabet(),
            source.sample_width(),
            source.min_entropy_mbit_per_sample(),
        )?;
        Ok(Self::new(source, cfg))
    }

    pub fn inner(&self) -> &S {
        &self.source
    }

    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.source
    }

    fn pull_and_validate_once(&mut self, buf: &mut [u8]) -> Result<usize, HealthError> {
        let id = self.source.id();
        let width = self.source.sample_width();
        let w_bytes = width.bytes();
        let aligned_cap = (buf.len() / w_bytes) * w_bytes;
        if aligned_cap == 0 {
            return Err(HealthError::InvalidConfig(
                "destination buffer smaller than SampleWidth",
            ));
        }

        let n = self
            .source
            .pull_raw_bytes(&mut buf[..aligned_cap])
            .map_err(|SourceReadError| {
                buf.zeroize();
                HealthError::SourceReadFailed { source_id: id }
            })?;

        if n == 0 || !n.is_multiple_of(w_bytes) || n > aligned_cap {
            buf.zeroize();
            return Err(HealthError::UnalignedSampleRead {
                source_id: id,
                read_bytes: n,
                width: w_bytes,
            });
        }

        let mut batch_err: Option<HealthError> = None;
        for sample_bytes in buf[..n].chunks_exact(w_bytes) {
            let symbol = width.decode_le(sample_bytes);
            if let Err(err) = self.monitor.observe_sample(symbol, id) {
                if matches!(err, HealthError::SourceQuarantined { .. }) {
                    buf.zeroize();
                    return Err(err);
                }
                if batch_err.is_none() {
                    batch_err = Some(err);
                }
            }
        }
        if let Some(err) = batch_err {
            buf.zeroize();
            return Err(err);
        }
        Ok(n / w_bytes)
    }
}

impl<S: EntropySource> SeedSource for MonitoredSource<S> {
    fn id(&self) -> &'static str {
        self.source.id()
    }
    fn kind(&self) -> SourceKind {
        self.source.kind()
    }
    fn state(&self) -> HealthState {
        self.monitor.state()
    }
    fn min_entropy_mbit_per_sample(&self) -> u32 {
        self.source.min_entropy_mbit_per_sample()
    }

    fn ensure_healthy(&mut self) -> Result<(), HealthError> {
        let id = self.source.id();
        let mut discard_buf = [0u8; 128];

        for _ in 0..MAX_PULL_ROUNDS {
            match self.monitor.state() {
                HealthState::Healthy => {
                    discard_buf.zeroize();
                    return Ok(());
                }
                HealthState::Quarantined(reason) => {
                    discard_buf.zeroize();
                    return Err(HealthError::SourceQuarantined {
                        source_id: id,
                        reason,
                    });
                }
                HealthState::Startup { .. } | HealthState::Recovering { .. } => {
                    match self.pull_and_validate_once(&mut discard_buf) {
                        Ok(_) => discard_buf.zeroize(),
                        Err(HealthError::IntermittentFault { .. }) => discard_buf.zeroize(),
                        Err(fatal) => {
                            discard_buf.zeroize();
                            return Err(fatal);
                        }
                    }
                }
            }
        }

        discard_buf.zeroize();
        Err(HealthError::InsufficientEntropy {
            collected_mbit: 0,
            required_mbit: 1,
        })
    }

    fn pull_healthy_batch(&mut self, dest: &mut [u8]) -> Result<(usize, u64), HealthError> {
        if !self.monitor.is_healthy() {
            self.ensure_healthy()?;
        }
        let samples = self.pull_and_validate_once(dest)?;
        let bytes = samples * self.source.sample_width().bytes();
        let credited_mbit = (samples as u64) * (self.source.min_entropy_mbit_per_sample() as u64);
        Ok((bytes, credited_mbit))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct QuorumPolicy {
    pub min_healthy_sources: usize,
    pub require_physical_source: bool,
}

impl Default for QuorumPolicy {
    fn default() -> Self {
        Self {
            min_healthy_sources: 1,
            require_physical_source: false,
        }
    }
}

/// Multi-source entropy accumulator using FIPS 202 `SHA3-512`.
/// The hash's SP 800-90B status does not extend to the multi-block
/// counter-mode construction used for 128-byte seeds.
pub struct EntropyAccumulator {
    conditioner: Sha3_512,
    credited_mbit: u64,
    frames_absorbed: u64,
}

impl EntropyAccumulator {
    pub fn new(purpose_label: &[u8]) -> Self {
        let mut conditioner = Sha3_512::new();
        conditioner.update(b"CLATHRATE-SP800-90B-SHA3-512-CONDITIONER-v1:");
        conditioner.update(&(purpose_label.len() as u64).to_le_bytes());
        conditioner.update(purpose_label);
        Self {
            conditioner,
            credited_mbit: 0,
            frames_absorbed: 0,
        }
    }

    #[inline]
    pub const fn credited_mbit(&self) -> u64 {
        self.credited_mbit
    }

    fn absorb_framed_batch(
        &mut self,
        source_index: u8,
        kind: SourceKind,
        source_id: &[u8],
        raw_bytes: &[u8],
        batch_mbit: u64,
    ) {
        let kind_tag = match kind {
            SourceKind::Physical => 0x50u8,
            SourceKind::NonPhysical => 0x4Eu8,
        };
        self.conditioner.update(&[0xA5, source_index, kind_tag]);
        self.conditioner
            .update(&(source_id.len() as u32).to_le_bytes());
        self.conditioner.update(source_id);
        self.conditioner
            .update(&(raw_bytes.len() as u32).to_le_bytes());
        self.conditioner.update(raw_bytes);

        self.credited_mbit = self.credited_mbit.saturating_add(batch_mbit);
        self.frames_absorbed = self.frames_absorbed.wrapping_add(1);
    }

    fn finalize_counter_mode(&mut self, conditioned_out: &mut [u8]) {
        self.conditioner.update(&self.credited_mbit.to_le_bytes());
        self.conditioner.update(&self.frames_absorbed.to_le_bytes());
        self.conditioner
            .update(&(conditioned_out.len() as u64).to_le_bytes());

        let mut digest = [0u8; Sha3_512::OUTPUT_BYTES];
        for (block_idx, chunk) in conditioned_out
            .chunks_mut(Sha3_512::OUTPUT_BYTES)
            .enumerate()
        {
            let counter_u32 = (block_idx as u32).wrapping_add(1);
            let mut block_hasher = self.conditioner.fork_state();
            block_hasher.update(&counter_u32.to_le_bytes());
            block_hasher.finalize_into(&mut digest);
            chunk.copy_from_slice(&digest[..chunk.len()]);
            digest.zeroize();
        }
        self.zeroize();
    }

    pub fn collect_conditioned_seed(
        sources: &mut [&mut dyn SeedSource],
        required_mbit: u64,
        policy: QuorumPolicy,
        purpose_label: &[u8],
        conditioned_out: &mut [u8],
    ) -> Result<u64, HealthError> {
        if sources.len() > MAX_ACCUMULATOR_SOURCES {
            conditioned_out.zeroize();
            return Err(HealthError::TooManySources {
                count: sources.len(),
                max: MAX_ACCUMULATOR_SOURCES,
            });
        }
        if policy.min_healthy_sources == 0 {
            conditioned_out.zeroize();
            return Err(HealthError::InvalidConfig(
                "min_healthy_sources must be >= 1",
            ));
        }

        let mut scratch = [0u8; 64];

        'restart: for _ in 0..MAX_COLLECTION_RESTARTS {
            let mut acc = Self::new(purpose_label);
            let mut contributed = [false; MAX_ACCUMULATOR_SOURCES];
            let mut healthy_contributors = 0usize;
            let mut physical_contributed = false;

            for src in sources.iter_mut() {
                if !matches!(src.state(), HealthState::Quarantined(_)) {
                    let _ = src.ensure_healthy();
                }
            }

            for round in 0..MAX_PULL_ROUNDS {
                let mut progress_this_round = false;

                for (idx, src) in sources.iter_mut().enumerate() {
                    if matches!(src.state(), HealthState::Quarantined(_)) {
                        continue;
                    }
                    if round > 0 && src.min_entropy_mbit_per_sample() == 0 {
                        continue;
                    }

                    match src.pull_healthy_batch(&mut scratch) {
                        Ok((n_bytes, mbit)) => {
                            acc.absorb_framed_batch(
                                idx as u8,
                                src.kind(),
                                src.id().as_bytes(),
                                &scratch[..n_bytes],
                                mbit,
                            );
                            scratch.zeroize();

                            if !contributed[idx] {
                                contributed[idx] = true;
                                healthy_contributors += 1;
                                if src.kind() == SourceKind::Physical {
                                    physical_contributed = true;
                                }
                            }
                            if round == 0 || mbit > 0 {
                                progress_this_round = true;
                            }
                        }
                        Err(_) => {
                            scratch.zeroize();
                            if contributed[idx] {
                                continue 'restart;
                            }
                        }
                    }

                    if round > 0
                        && acc.credited_mbit >= required_mbit
                        && healthy_contributors >= policy.min_healthy_sources
                        && (!policy.require_physical_source || physical_contributed)
                    {
                        break;
                    }
                }

                if acc.credited_mbit >= required_mbit
                    && healthy_contributors >= policy.min_healthy_sources
                    && (!policy.require_physical_source || physical_contributed)
                {
                    let total_credited = acc.credited_mbit;
                    acc.finalize_counter_mode(conditioned_out);
                    return Ok(total_credited);
                }

                if !progress_this_round {
                    break;
                }
            }

            conditioned_out.zeroize();
            if healthy_contributors < policy.min_healthy_sources {
                return Err(HealthError::QuorumNotMet {
                    healthy_contributors,
                    min_required: policy.min_healthy_sources,
                });
            }
            if policy.require_physical_source && !physical_contributed {
                return Err(HealthError::PhysicalSourceRequired);
            }
            return Err(HealthError::InsufficientEntropy {
                collected_mbit: acc.credited_mbit,
                required_mbit,
            });
        }

        scratch.zeroize();
        conditioned_out.zeroize();
        Err(HealthError::InsufficientEntropy {
            collected_mbit: 0,
            required_mbit,
        })
    }
}

impl Zeroize for EntropyAccumulator {
    fn zeroize(&mut self) {
        self.conditioner.zeroize();
        self.credited_mbit.zeroize();
        self.frames_absorbed.zeroize();
    }
}

impl Drop for EntropyAccumulator {
    fn drop(&mut self) {
        self.zeroize();
    }
}

pub fn instantiate_xdrbg256_from_sources(
    drbg: &mut Xdrbg256,
    sources: &mut [&mut dyn SeedSource],
    policy: QuorumPolicy,
    alpha: &[u8],
) -> Result<u64, HealthError> {
    let mut seed = [0u8; 64];
    let res = EntropyAccumulator::collect_conditioned_seed(
        sources,
        XDRBG256_INIT_TARGET_MBIT,
        policy,
        b"XDRBG-256-INSTANTIATE",
        &mut seed,
    );
    let credited = match res {
        Ok(c) => c,
        Err(e) => {
            seed.zeroize();
            return Err(e);
        }
    };
    let out = drbg
        .instantiate(&seed, alpha)
        .map(|()| credited)
        .map_err(HealthError::Drbg);
    seed.zeroize();
    out
}

pub fn reseed_xdrbg256_from_sources(
    drbg: &mut Xdrbg256,
    sources: &mut [&mut dyn SeedSource],
    policy: QuorumPolicy,
    alpha: &[u8],
) -> Result<u64, HealthError> {
    let mut seed = [0u8; 64];
    let res = EntropyAccumulator::collect_conditioned_seed(
        sources,
        XDRBG256_RESEED_TARGET_MBIT,
        policy,
        b"XDRBG-256-RESEED",
        &mut seed,
    );
    let credited = match res {
        Ok(c) => c,
        Err(e) => {
            seed.zeroize();
            return Err(e);
        }
    };
    let out = drbg
        .reseed(&seed, alpha)
        .map(|()| credited)
        .map_err(HealthError::Drbg);
    seed.zeroize();
    out
}

pub fn instantiate_xdrbg512_from_sources(
    drbg: &mut Xdrbg512,
    sources: &mut [&mut dyn SeedSource],
    policy: QuorumPolicy,
    alpha: &[u8],
) -> Result<u64, HealthError> {
    let mut seed = [0u8; 128];
    let res = EntropyAccumulator::collect_conditioned_seed(
        sources,
        XDRBG512_INIT_TARGET_MBIT,
        policy,
        b"XDRBG-512-INSTANTIATE",
        &mut seed,
    );
    let credited = match res {
        Ok(c) => c,
        Err(e) => {
            seed.zeroize();
            return Err(e);
        }
    };
    let out = drbg
        .instantiate(&seed, alpha)
        .map(|()| credited)
        .map_err(HealthError::Drbg);
    seed.zeroize();
    out
}

pub fn reseed_xdrbg512_from_sources(
    drbg: &mut Xdrbg512,
    sources: &mut [&mut dyn SeedSource],
    policy: QuorumPolicy,
    alpha: &[u8],
) -> Result<u64, HealthError> {
    let mut seed = [0u8; 128];
    let res = EntropyAccumulator::collect_conditioned_seed(
        sources,
        XDRBG512_RESEED_TARGET_MBIT,
        policy,
        b"XDRBG-512-RESEED",
        &mut seed,
    );
    let credited = match res {
        Ok(c) => c,
        Err(e) => {
            seed.zeroize();
            return Err(e);
        }
    };
    let out = drbg
        .reseed(&seed, alpha)
        .map(|()| credited)
        .map_err(HealthError::Drbg);
    seed.zeroize();
    out
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn production_apt_recurrence_and_anchor_threshold() {
        for (window, max_h) in [(1024, 1_000), (512, 64_000)] {
            for h in 1..=max_h {
                // Exercise both instrumented sweeps; the exponent only affects tail selection.
                let cutoff = compute_apt_cutoff(window, h, 20);
                assert!((2..=window).contains(&cutoff));
            }
        }

        let cutoff = compute_apt_cutoff(512, 4_000, 20);
        let mut apt = AdaptiveProportionTest::new(512, cutoff, compute_apt_cutoff(512, 4_000, 50));
        assert_eq!(apt.observe(7), Ok(()));
        for _ in 0..450 {
            assert_eq!(apt.observe(8), Ok(()));
        }
        for _ in 0..60 {
            assert_eq!(apt.observe(7), Ok(()));
        }
        assert_eq!(apt.observe(7), Err(FaultTier::Intermittent));
    }

    #[test]
    fn production_q38_against_decimal() {
        if std::env::var("CLATHRATE_SKIP_EXTERNAL_PYTHON_MATH").as_deref() == Ok("1") {
            std::eprintln!("EXPLICITLY SKIPPED production_q38_against_decimal");
            return;
        }
        let py_script = r#"
from decimal import Decimal as D, getcontext
getcontext().prec = 160
fractions = [D(2) ** (-D(r) / 1000) for r in range(1000)]
peak = (D(0), 0)
for h in range(1, 24001):
    q, r = divmod(h, 1000)
    exact = fractions[r] * (1 << (38 - q))
    nearest = round(exact)
    peak = max(peak, (abs(exact - nearest), h))
    print(nearest)
if peak[0] >= D("0.5") or f"{peak[0]:.8f}" != "0.49998824" or peak[1] != 18377:
    raise RuntimeError(f"unexpected rounding peak: {peak}")
"#;
        let run_py = |bin: &str| {
            std::process::Command::new(bin)
                .args(["-c", py_script])
                .output()
        };
        #[cfg(not(windows))]
        let output = run_py("python3").expect("python3 required for Q38 verification");
        #[cfg(windows)]
        let output = match run_py("python") {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                run_py("python3").expect("python or python3 required for Q38 verification")
            }
            Ok(out) if out.status.code() == Some(9009) => {
                run_py("python3").expect("python or python3 required for Q38 verification")
            }
            other => other.expect("python required for Q38 verification"),
        };
        assert!(
            output.status.success(),
            "{}",
            std::string::String::from_utf8_lossy(&output.stderr)
        );
        let mut lines = core::str::from_utf8(&output.stdout).unwrap().lines();
        assert_eq!(LN2_Q64, 12_786_308_645_202_655_651);
        for h in 1..=24_000 {
            let expected = lines.next().unwrap().parse::<u128>().unwrap();
            assert_eq!(pow2_neg_q38(h), expected, "h={h}");
        }
        assert!(lines.next().is_none());
    }

    struct CounterSource {
        id: &'static str,
        kind: SourceKind,
        h_mbit: u32,
        counter: u64,
        stuck_value: Option<u8>,
        alternating_bias: bool,
        alt_phase: bool,
    }

    impl CounterSource {
        fn new(id: &'static str, kind: SourceKind, h_mbit: u32) -> Self {
            Self {
                id,
                kind,
                h_mbit,
                counter: 1,
                stuck_value: None,
                alternating_bias: false,
                alt_phase: false,
            }
        }
    }

    impl EntropySource for CounterSource {
        fn id(&self) -> &'static str {
            self.id
        }
        fn kind(&self) -> SourceKind {
            self.kind
        }
        fn min_entropy_mbit_per_sample(&self) -> u32 {
            self.h_mbit
        }
        fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
            for b in dest.iter_mut() {
                if let Some(v) = self.stuck_value {
                    *b = v;
                } else if self.alternating_bias {
                    // Stateful alternation across batch boundaries so RCT never trips
                    self.alt_phase = !self.alt_phase;
                    if self.alt_phase {
                        *b = 0x42;
                    } else {
                        self.counter = self
                            .counter
                            .wrapping_mul(6364136223846793005)
                            .wrapping_add(1);
                        let v = (self.counter >> 32) as u8;
                        *b = if v == 0x42 { 0x43 } else { v };
                    }
                } else {
                    self.counter = self
                        .counter
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1);
                    *b = (self.counter >> 56) as u8;
                }
            }
            Ok(dest.len())
        }
    }

    #[test]
    fn sp800_90b_rct_and_apt_reference_cutoffs() {
        // SP 800-90B §4.4.1 Table 1 reference values (alpha = 2^-20)
        assert_eq!(compute_rct_cutoff(500, 20), 41);
        assert_eq!(compute_rct_cutoff(1_000, 20), 21);
        assert_eq!(compute_rct_cutoff(4_000, 20), 6);
        assert_eq!(compute_rct_cutoff(8_000, 20), 4);

        // SP 800-90B §4.4.2 exact 1 + CRITBINOM(512, 2^-H, 1 - 2^-20) cutoffs
        assert_eq!(compute_apt_cutoff(512, 500, 20), 410);
        assert_eq!(compute_apt_cutoff(512, 1_000, 20), 311);
        assert_eq!(compute_apt_cutoff(512, 2_000, 20), 177);
        assert_eq!(compute_apt_cutoff(512, 4_000, 20), 62);
        assert_eq!(compute_apt_cutoff(512, 6_000, 20), 25);
        assert_eq!(compute_apt_cutoff(512, 8_000, 20), 13);
    }

    #[test]
    fn startup_failure_quarantines_stuck_source() {
        let mut src = CounterSource::new("stuck-trng", SourceKind::Physical, 4_000);
        src.stuck_value = Some(0xFF);
        let mut mon = MonitoredSource::with_standard_health(src).unwrap();

        let err = mon.ensure_healthy().unwrap_err();
        assert_eq!(
            err,
            HealthError::SourceQuarantined {
                source_id: "stuck-trng",
                reason: HealthFailureReason::StartupFailed,
            }
        );
        assert_eq!(
            mon.state(),
            HealthState::Quarantined(HealthFailureReason::StartupFailed)
        );
    }

    #[test]
    fn apt_mid_window_fault_immediately_rejects_and_escalates() {
        let src = CounterSource::new("apt-source", SourceKind::Physical, 7_500);
        let mut mon = MonitoredSource::with_standard_health(src).unwrap();
        mon.ensure_healthy().unwrap();
        assert_eq!(mon.state(), HealthState::Healthy);

        // Now inject an alternating 0x42 stream (50% 0x42s, 0 consecutive repeats -> RCT stays quiet).
        // For h = 7.5 bits/byte, APT intermittent cutoff is ~15 and permanent cutoff is ~32.
        // Within a single 40-byte batch (< 512 window!), 20 matches exceed intermittent (15),
        // proving mid-window APT rejects and wipes the batch immediately.
        mon.inner_mut().alternating_bias = true;
        let mut batch = [0xAAu8; 40];
        let err = mon.pull_healthy_batch(&mut batch).unwrap_err();
        assert_eq!(batch, [0u8; 40]);
        assert!(matches!(
            err,
            HealthError::IntermittentFault {
                source_id: "apt-source"
            }
        ));

        // Attempting recovery while still biased hits permanent APT cutoff inside the same window!
        let fatal = mon.ensure_healthy().unwrap_err();
        assert_eq!(
            fatal,
            HealthError::SourceQuarantined {
                source_id: "apt-source",
                reason: HealthFailureReason::AptPermanent,
            }
        );
    }

    #[test]
    fn multi_source_quorum_instantiates_and_reseeds_xdrbg256_and_512() {
        let mut s_os = MonitoredSource::with_standard_health(CounterSource::new(
            "os",
            SourceKind::NonPhysical,
            7_500,
        ))
        .unwrap();
        let mut s_phys = MonitoredSource::with_standard_health(CounterSource::new(
            "jitter",
            SourceKind::Physical,
            4_000,
        ))
        .unwrap();

        let policy = QuorumPolicy {
            min_healthy_sources: 2,
            require_physical_source: true,
        };

        let mut drbg256 = Xdrbg256::new_unseeded();
        let credited = instantiate_xdrbg256_from_sources(
            &mut drbg256,
            &mut [&mut s_os, &mut s_phys],
            policy,
            b"clathrate-256",
        )
        .unwrap();
        assert!(credited >= XDRBG256_INIT_TARGET_MBIT);

        let mut out256 = [0u8; 64];
        drbg256.generate(&mut out256, &[]).unwrap();
        assert_ne!(out256, [0u8; 64]);

        let reseeded = reseed_xdrbg256_from_sources(
            &mut drbg256,
            &mut [&mut s_os, &mut s_phys],
            policy,
            b"reseed-256",
        )
        .unwrap();
        assert!(reseeded >= XDRBG256_RESEED_TARGET_MBIT);

        let mut drbg512 = Xdrbg512::new_unseeded();
        let credited512 = instantiate_xdrbg512_from_sources(
            &mut drbg512,
            &mut [&mut s_os, &mut s_phys],
            policy,
            b"clathrate-512",
        )
        .unwrap();
        assert!(credited512 >= XDRBG512_INIT_TARGET_MBIT);

        let mut out512 = [0u8; 64];
        drbg512.generate(&mut out512, &[]).unwrap();
        assert_ne!(out512, [0u8; 64]);
    }
}
