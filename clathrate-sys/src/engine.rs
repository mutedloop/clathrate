// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

use core::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use zeroize::Zeroize;

use clathrate_core::{
    DEFAULT_MAX_BYTES_PER_SEED, DEFAULT_MAX_GENERATE_CALLS, FallibleByteSource, HealthError,
    HealthFailureReason, HealthState, MAX_ACCUMULATOR_SOURCES, MAX_ALPHA_BYTES, MonitoredSource,
    QuorumPolicy, RbgRngExt, SeedSource, SourceKind, Xdrbg256, Xdrbg512, XdrbgError,
    instantiate_xdrbg256_from_sources, instantiate_xdrbg512_from_sources,
    reseed_xdrbg256_from_sources, reseed_xdrbg512_from_sources,
};

use crate::platform::{OsPlatform, PlatformHooks};
use crate::secure_page::{LockPolicy, PageError, PageProtectionStatus, SecurePageBox, VaultedDrbg};
use crate::sources::{CpuHwRngSource, CpuJitterSource, OsEntropySource};

/// Default SP 800-90C / `leancrypto`-style maximum wall-clock interval (`300s`) between reseeds.
pub const DEFAULT_RESEED_INTERVAL: Duration = Duration::from_secs(300);

/// Errors returned by [`ClathrateRbg256`], [`ClathrateRbg512`], or the global sharded pool.
#[derive(Debug, PartialEq, Eq)]
pub enum ClathrateRbgError {
    Page(PageError),
    Health(HealthError),
    Drbg(XdrbgError),
    TooManyCustomSources { max: usize },
    GlobalPoolPoisoned,
}

impl fmt::Display for ClathrateRbgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Page(e) => write!(f, "secure page error: {e}"),
            Self::Health(e) => write!(f, "entropy health/quorum error: {e}"),
            Self::Drbg(e) => write!(f, "XDRBG error: {e}"),
            Self::TooManyCustomSources { max } => {
                write!(f, "cannot attach more than {max} total entropy sources")
            }
            Self::GlobalPoolPoisoned => f.write_str("global RBG shard mutex poisoned"),
        }
    }
}

impl core::error::Error for ClathrateRbgError {}

impl From<PageError> for ClathrateRbgError {
    fn from(e: PageError) -> Self {
        Self::Page(e)
    }
}

impl From<HealthError> for ClathrateRbgError {
    fn from(e: HealthError) -> Self {
        Self::Health(e)
    }
}

impl From<XdrbgError> for ClathrateRbgError {
    fn from(e: XdrbgError) -> Self {
        Self::Drbg(e)
    }
}

/// Runtime configuration for [`ClathrateRbg256`] and [`ClathrateRbg512`].
#[derive(Clone, Copy, Debug)]
pub struct ClathrateRbgConfig {
    pub lock_policy: LockPolicy,
    pub quorum: QuorumPolicy,
    pub reseed_interval: Option<Duration>,
    pub max_calls_between_reseeds: u64,
    pub max_bytes_between_reseeds: u64,
}

impl Default for ClathrateRbgConfig {
    fn default() -> Self {
        Self {
            lock_policy: LockPolicy::BestEffort,
            quorum: QuorumPolicy::default(),
            reseed_interval: Some(DEFAULT_RESEED_INTERVAL),
            max_calls_between_reseeds: DEFAULT_MAX_GENERATE_CALLS,
            max_bytes_between_reseeds: DEFAULT_MAX_BYTES_PER_SEED,
        }
    }
}

impl ClathrateRbgConfig {
    /// Strict multi-source preset requiring at least 2 healthy sources including a physical source.
    /// It does not enforce a physical entropy floor or guarantee resistance to OS RNG compromise.
    pub const fn strict_hybrid() -> Self {
        Self {
            lock_policy: LockPolicy::BestEffort,
            quorum: QuorumPolicy {
                min_healthy_sources: 2,
                require_physical_source: true,
            },
            reseed_interval: Some(DEFAULT_RESEED_INTERVAL),
            max_calls_between_reseeds: DEFAULT_MAX_GENERATE_CALLS,
            max_bytes_between_reseeds: DEFAULT_MAX_BYTES_PER_SEED,
        }
    }
}

struct SourceBundle {
    os: MonitoredSource<OsEntropySource>,
    jitter: Option<MonitoredSource<CpuJitterSource>>,
    hw: Option<MonitoredSource<CpuHwRngSource>>,
    custom: Vec<Box<dyn SeedSource + Send>>,
}

struct MixOnly<'a> {
    source: &'a mut dyn SeedSource,
    failed: bool,
}

impl SeedSource for MixOnly<'_> {
    fn id(&self) -> &'static str {
        self.source.id()
    }

    fn kind(&self) -> SourceKind {
        self.source.kind()
    }

    fn state(&self) -> HealthState {
        if self.failed {
            HealthState::Quarantined(HealthFailureReason::RetryLimitExceeded)
        } else {
            self.source.state()
        }
    }

    fn min_entropy_mbit_per_sample(&self) -> u32 {
        0
    }

    fn ensure_healthy(&mut self) -> Result<(), HealthError> {
        let result = self.source.ensure_healthy();
        self.failed |= result.is_err();
        result
    }

    fn pull_healthy_batch(&mut self, dest: &mut [u8]) -> Result<(usize, u64), HealthError> {
        let result = self.source.pull_healthy_batch(dest);
        self.failed |= result.is_err();
        result.map(|(bytes, _)| (bytes, 0))
    }
}

impl SourceBundle {
    fn new() -> Result<Self, HealthError> {
        let os = MonitoredSource::with_standard_health(OsEntropySource::new())?;
        let jitter = if CpuJitterSource::is_available() {
            Some(MonitoredSource::with_standard_health(
                CpuJitterSource::new(),
            )?)
        } else {
            None
        };
        let hw = if CpuHwRngSource::is_available() {
            Some(MonitoredSource::with_standard_health(CpuHwRngSource::new())?)
        } else {
            None
        };
        Ok(Self {
            os,
            jitter,
            hw,
            custom: Vec::new(),
        })
    }

    fn total_sources(&self) -> usize {
        1 + usize::from(self.jitter.is_some()) + usize::from(self.hw.is_some()) + self.custom.len()
    }

    fn add_custom(&mut self, source: Box<dyn SeedSource + Send>) -> Result<(), ClathrateRbgError> {
        if self.total_sources() >= MAX_ACCUMULATOR_SOURCES {
            return Err(ClathrateRbgError::TooManyCustomSources {
                max: MAX_ACCUMULATOR_SOURCES,
            });
        }
        self.custom.push(source);
        Ok(())
    }

    fn with_source_refs<R>(
        &mut self,
        os_credit_only: bool,
        f: impl FnOnce(&mut [&mut dyn SeedSource]) -> R,
    ) -> R {
        let mut refs: Vec<&mut dyn SeedSource> = Vec::with_capacity(self.total_sources());
        refs.push(&mut self.os);
        if let Some(j) = self.jitter.as_mut() {
            refs.push(j);
        }
        if let Some(h) = self.hw.as_mut() {
            refs.push(h);
        }
        for ext in self.custom.iter_mut() {
            refs.push(ext.as_mut());
        }
        if os_credit_only {
            let mut optional: Vec<_> = refs
                .drain(1..)
                .map(|source| MixOnly {
                    source,
                    failed: false,
                })
                .collect();
            refs.extend(
                optional
                    .iter_mut()
                    .map(|source| source as &mut dyn SeedSource),
            );
            f(&mut refs)
        } else {
            f(&mut refs)
        }
    }
}

#[inline]
fn build_ambient_alpha(context_token: &[u8; 24]) -> [u8; 32] {
    let mut ambient = [0u8; 32];
    ambient[..24].copy_from_slice(context_token);
    let tick = OsPlatform::sample_high_res_timer()
        .or_else(OsPlatform::monotonic_seconds)
        .unwrap_or(0);
    ambient[24..32].copy_from_slice(&tick.to_le_bytes());
    ambient
}

#[inline]
fn reseed_due_by_time(
    reseed_interval: Option<Duration>,
    last_seed_secs: Option<u64>,
    now_secs: Option<u64>,
) -> bool {
    match (reseed_interval, last_seed_secs, now_secs) {
        (Some(interval), Some(last), Some(now)) => {
            now < last || now.saturating_sub(last) >= interval.as_secs()
        }
        _ => false,
    }
}

/// Exact `2^-53` scale factor for 53-bit IEEE-754 uniform `[0.0, 1.0)` `f64` conversion.
const F64_SCALE_53: f64 = 1.0 / ((1u64 << 53) as f64);

/// Exact `2^-24` scale factor for 24-bit IEEE-754 uniform `[0.0, 1.0)` `f32` conversion.
const F32_SCALE_24: f32 = 1.0 / ((1u32 << 24) as f32);

#[inline]
pub(crate) fn u64_to_f64_01(word: u64) -> f64 {
    ((word >> 11) as f64) * F64_SCALE_53
}

#[inline]
pub(crate) fn u32_to_f32_01(word: u32) -> f32 {
    ((word >> 8) as f32) * F32_SCALE_24
}

macro_rules! impl_clathrate_rbg_engine {
    (
        $name:ident,
        $drbg_ty:ty,
        $new_vault_fn:ident,
        $inst_fn:ident,
        $reseed_fn:ident,
        $doc:expr
    ) => {
        #[doc = $doc]
        pub struct $name {
            vault: SecurePageBox<VaultedDrbg<$drbg_ty>>,
            sources: SourceBundle,
            config: ClathrateRbgConfig,
            reseed_count: u64,
            os_credit_only: bool,
        }

        impl $name {
            /// Creates and immediately instantiates the RBG from live health-checked sources.
            pub fn new(config: ClathrateRbgConfig) -> Result<Self, ClathrateRbgError> {
                let mut rbg = Self::new_lazy(config)?;
                rbg.reseed_with_alpha(&[])?;
                Ok(rbg)
            }

            /// Allocates the guarded page and health monitors without pulling startup entropy
            /// until the first `generate` or `reseed` call (useful when registering custom sources first).
            pub fn new_lazy(config: ClathrateRbgConfig) -> Result<Self, ClathrateRbgError> {
                Self::new_lazy_with_credit_policy(config, false)
            }

            /// Creates a lazy engine that credits only the trusted OS source.
            ///
            /// Healthy supplemental inputs may be mixed without contributing entropy credit.
            /// Requires the default source quorum; this is not a strict hybrid policy.
            /// Like [`Self::new_lazy`], this does not collect seed material until first use.
            pub fn new_lazy_os_credit_only(
                config: ClathrateRbgConfig,
            ) -> Result<Self, ClathrateRbgError> {
                if config.quorum.min_healthy_sources != 1 || config.quorum.require_physical_source {
                    return Err(HealthError::InvalidConfig(
                        "OS-credit-only policy requires the default source quorum",
                    )
                    .into());
                }
                Self::new_lazy_with_credit_policy(config, true)
            }

            fn new_lazy_with_credit_policy(
                config: ClathrateRbgConfig,
                os_credit_only: bool,
            ) -> Result<Self, ClathrateRbgError> {
                let token = OsPlatform::execution_context_token();
                let mut vault = SecurePageBox::$new_vault_fn(config.lock_policy, token)?;
                vault.drbg.set_reseed_limits(
                    config.max_calls_between_reseeds,
                    config.max_bytes_between_reseeds,
                );
                let sources = SourceBundle::new()?;
                Ok(Self {
                    vault,
                    sources,
                    config,
                    reseed_count: 0,
                    os_credit_only,
                })
            }

            /// Appends a supplemental source. In OS-credit-only mode its credit is ignored.
            pub fn add_seed_source(
                &mut self,
                source: Box<dyn SeedSource + Send>,
            ) -> Result<(), ClathrateRbgError> {
                self.sources.add_custom(source)
            }

            #[inline]
            pub fn protection_status(&self) -> PageProtectionStatus {
                self.vault.protection_status()
            }

            #[inline]
            pub const fn reseed_count(&self) -> u64 {
                self.reseed_count
            }

            /// Forces an immediate SP 800-90B conditioned reseed (or initial instantiation).
            pub fn reseed_with_alpha(&mut self, alpha: &[u8]) -> Result<u64, ClathrateRbgError> {
                if alpha.len() > MAX_ALPHA_BYTES {
                    return Err(ClathrateRbgError::Drbg(XdrbgError::AlphaTooLong {
                        len: alpha.len(),
                        max: MAX_ALPHA_BYTES,
                    }));
                }

                let current_token = OsPlatform::execution_context_token();
                let now_secs = OsPlatform::monotonic_seconds();
                let mut ambient = build_ambient_alpha(&current_token);
                let eff_alpha = if alpha.is_empty() {
                    &ambient[..]
                } else {
                    alpha
                };

                let needs_fresh_init = self.vault.is_wiped_on_fork()
                    || match self.vault.try_get() {
                        Ok(v) => !v.drbg.is_instantiated() || v.context_token != current_token,
                        Err(_) => true,
                    };

                let quorum = self.config.quorum;
                let max_calls = self.config.max_calls_between_reseeds;
                let max_bytes = self.config.max_bytes_between_reseeds;

                let res = if needs_fresh_init {
                    let mut credited_out = 0u64;
                    let init_res = self.vault.force_reinit_with(|| {
                        let mut drbg = <$drbg_ty>::new_unseeded();
                        drbg.set_reseed_limits(max_calls, max_bytes);
                        let c = self.sources.with_source_refs(self.os_credit_only, |srcs| {
                            $inst_fn(&mut drbg, srcs, quorum, eff_alpha)
                        })?;
                        credited_out = c;
                        Ok::<_, HealthError>(VaultedDrbg {
                            drbg,
                            context_token: current_token,
                            last_seed_epoch_secs: now_secs,
                        })
                    });
                    init_res
                        .map(|_| credited_out)
                        .map_err(ClathrateRbgError::Health)
                } else {
                    let v = self.vault.try_get_mut()?;
                    let c = self.sources.with_source_refs(self.os_credit_only, |srcs| {
                        $reseed_fn(&mut v.drbg, srcs, quorum, eff_alpha)
                    })?;
                    v.context_token = current_token;
                    v.last_seed_epoch_secs = now_secs;
                    Ok(c)
                };

                ambient.zeroize();
                if res.is_ok() {
                    self.reseed_count = self.reseed_count.saturating_add(1);
                }
                res
            }

            /// Generates bytes with optional `alpha` (at most 84 bytes), checking
            /// call, byte and time limits. Detected context changes trigger an
            /// initialization attempt. VM restores may go undetected. After a
            /// multithreaded fork, exec before using Clathrate in the child.
            pub fn generate(
                &mut self,
                dest: &mut [u8],
                alpha: &[u8],
            ) -> Result<(), ClathrateRbgError> {
                self.generate_internal(dest, alpha, false)
            }

            /// SP 800-90C `RBG2` Prediction-Resistant generation: forces an immediate on-demand
            /// reseed from live entropy sources before squeezing output into `dest`.
            pub fn generate_pr(
                &mut self,
                dest: &mut [u8],
                alpha: &[u8],
            ) -> Result<(), ClathrateRbgError> {
                self.generate_internal(dest, alpha, true)
            }

            /// Uniform 24-bit `f32` in `[0.0, 1.0)`.
            #[inline]
            pub fn try_f32_01(&mut self) -> Result<f32, ClathrateRbgError> {
                self.try_u32().map(u32_to_f32_01)
            }

            /// Uniform 53-bit `f64` in `[0.0, 1.0)`.
            #[inline]
            pub fn try_f64_01(&mut self) -> Result<f64, ClathrateRbgError> {
                self.try_u64().map(u64_to_f64_01)
            }

            /// Wraps this RBG in an infallible [`ClathrateRng`] adapter (panicking if an unrecoverable
            /// entropy/health fault occurs) that implements `rand_core::Rng` + `rand_core::CryptoRng`.
            #[inline]
            pub fn into_rng(self) -> ClathrateRng<Self> {
                ClathrateRng(self)
            }

            fn generate_internal(
                &mut self,
                dest: &mut [u8],
                alpha: &[u8],
                prediction_resistance: bool,
            ) -> Result<(), ClathrateRbgError> {
                if alpha.len() > MAX_ALPHA_BYTES {
                    dest.zeroize();
                    return Err(ClathrateRbgError::Drbg(XdrbgError::AlphaTooLong {
                        len: alpha.len(),
                        max: MAX_ALPHA_BYTES,
                    }));
                }

                let current_token = OsPlatform::execution_context_token();
                let now_secs = OsPlatform::monotonic_seconds();

                let must_seed_or_reseed = if self.vault.is_wiped_on_fork() {
                    true
                } else {
                    match self.vault.try_get() {
                        Ok(v) => {
                            !v.drbg.is_instantiated()
                                || v.context_token != current_token
                                || prediction_resistance
                                || reseed_due_by_time(
                                    self.config.reseed_interval,
                                    v.last_seed_epoch_secs,
                                    now_secs,
                                )
                        }
                        Err(_) => true,
                    }
                };

                if must_seed_or_reseed {
                    if let Err(e) = self.reseed_with_alpha(alpha) {
                        dest.zeroize();
                        return Err(e);
                    }
                }

                let mut ambient = build_ambient_alpha(&current_token);
                let eff_alpha = if alpha.is_empty() {
                    &ambient[..]
                } else {
                    alpha
                };

                let first_try = self
                    .vault
                    .try_get_mut()
                    .map_err(ClathrateRbgError::Page)
                    .and_then(|v| {
                        v.drbg
                            .generate(dest, eff_alpha)
                            .map_err(ClathrateRbgError::Drbg)
                    });

                let final_res = match first_try {
                    Ok(()) => Ok(()),
                    Err(ClathrateRbgError::Drbg(XdrbgError::ReseedRequired)) => {
                        if let Err(e) = self.reseed_with_alpha(&[]) {
                            ambient.zeroize();
                            dest.zeroize();
                            return Err(e);
                        }
                        self.vault
                            .try_get_mut()
                            .map_err(ClathrateRbgError::Page)
                            .and_then(|v| {
                                v.drbg
                                    .generate(dest, eff_alpha)
                                    .map_err(ClathrateRbgError::Drbg)
                            })
                    }
                    Err(other) => Err(other),
                };

                ambient.zeroize();
                if final_res.is_err() {
                    dest.zeroize();
                }
                final_res
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("vault", &self.vault)
                    .field("total_sources", &self.sources.total_sources())
                    .field("reseed_count", &self.reseed_count)
                    .finish()
            }
        }

        impl FallibleByteSource for $name {
            type Error = ClathrateRbgError;

            #[inline]
            fn try_fill_rng_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
                self.generate(dest, &[])
            }
        }

        #[cfg(feature = "rand-core")]
        impl rand_core::TryRng for $name {
            type Error = ClathrateRbgError;

            #[inline]
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                let mut buf = [0u8; 4];
                self.generate(&mut buf, &[])?;
                let val = u32::from_le_bytes(buf);
                buf.zeroize();
                Ok(val)
            }

            #[inline]
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                let mut buf = [0u8; 8];
                self.generate(&mut buf, &[])?;
                let val = u64::from_le_bytes(buf);
                buf.zeroize();
                Ok(val)
            }

            #[inline]
            fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
                self.generate(dst, &[])
            }
        }

        #[cfg(feature = "rand-core")]
        impl rand_core::TryCryptoRng for $name {}
    };
}

impl_clathrate_rbg_engine!(
    ClathrateRbg256,
    Xdrbg256,
    new_unseeded_xdrbg256,
    instantiate_xdrbg256_from_sources,
    reseed_xdrbg256_from_sources,
    "Experimental `XDRBG-256` engine using `SHAKE256`, with source health checks \
     and platform-dependent process context detection. VM restore detection is not guaranteed."
);

impl_clathrate_rbg_engine!(
    ClathrateRbg512,
    Xdrbg512,
    new_unseeded_xdrbg512,
    instantiate_xdrbg512_from_sources,
    reseed_xdrbg512_from_sources,
    "Research `XDRBG-512` engine using nonstandard `SHAKE512`, with source health checks \
     and platform-dependent process context detection. VM restore detection is not guaranteed."
);

// ============================================================================
// BOUNDED 4-SHARD GLOBAL POOL (WORK-STEALING, BOUNDED MLOCK FOOTPRINT)
// ============================================================================

const GLOBAL_POOL_SHARDS: usize = 4;

struct GlobalPool {
    shards: [Mutex<Option<ClathrateRbg256>>; GLOBAL_POOL_SHARDS],
}

fn global_pool() -> &'static GlobalPool {
    static POOL: OnceLock<GlobalPool> = OnceLock::new();
    POOL.get_or_init(|| GlobalPool {
        shards: std::array::from_fn(|_| Mutex::new(None)),
    })
}

fn current_thread_home_shard() -> usize {
    static NEXT_THREAD_ID: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static HOME_SHARD: usize = NEXT_THREAD_ID.fetch_add(1, Ordering::Relaxed) & (GLOBAL_POOL_SHARDS - 1);
    }
    HOME_SHARD.with(|&idx| idx)
}

fn with_global_shard<R>(
    f: impl FnOnce(&mut ClathrateRbg256) -> Result<R, ClathrateRbgError>,
) -> Result<R, ClathrateRbgError> {
    let pool = global_pool();
    let home = current_thread_home_shard();

    // First try uncontended lock acquisition across shards starting from `home`
    for offset in 0..GLOBAL_POOL_SHARDS {
        let idx = (home + offset) & (GLOBAL_POOL_SHARDS - 1);
        if let Ok(mut guard) = pool.shards[idx].try_lock() {
            if guard.is_none() {
                *guard = Some(ClathrateRbg256::new(ClathrateRbgConfig::default())?);
            }
            return f(guard.as_mut().expect("shard initialized"));
        }
    }

    // All shards busy: block on home shard
    let mut guard = pool.shards[home]
        .lock()
        .map_err(|_| ClathrateRbgError::GlobalPoolPoisoned)?;
    if guard.is_none() {
        *guard = Some(ClathrateRbg256::new(ClathrateRbgConfig::default())?);
    }
    f(guard.as_mut().expect("shard initialized"))
}

/// Fills `dest` using the process-wide 4-shard `ClathrateRbg256` pool.
pub fn global_fill(dest: &mut [u8]) -> Result<(), ClathrateRbgError> {
    with_global_shard(|rbg| rbg.generate(dest, &[]))
}

/// Fills `dest` with explicit additional input `alpha` (`<= 84` B) using the global pool.
pub fn global_fill_with_alpha(dest: &mut [u8], alpha: &[u8]) -> Result<(), ClathrateRbgError> {
    with_global_shard(|rbg| rbg.generate(dest, alpha))
}

/// Fills `dest` with SP 800-90C `RBG2` prediction resistance (fresh live reseed before output).
pub fn global_fill_pr(dest: &mut [u8], alpha: &[u8]) -> Result<(), ClathrateRbgError> {
    with_global_shard(|rbg| rbg.generate_pr(dest, alpha))
}

/// Forces an immediate SP 800-90B conditioned reseed on all active shards in the global pool.
/// Shards are updated sequentially. Concurrent draws can interleave and an error
/// does not roll back shards that have already reseeded.
pub fn global_reseed() -> Result<(), ClathrateRbgError> {
    let pool = global_pool();
    let mut reseeded_any = false;
    for shard in &pool.shards {
        let mut guard = shard
            .lock()
            .map_err(|_| ClathrateRbgError::GlobalPoolPoisoned)?;
        if let Some(rbg) = guard.as_mut() {
            rbg.reseed_with_alpha(&[])?;
            reseeded_any = true;
        }
    }
    if !reseeded_any {
        let mut guard = pool.shards[0]
            .lock()
            .map_err(|_| ClathrateRbgError::GlobalPoolPoisoned)?;
        *guard = Some(ClathrateRbg256::new(ClathrateRbgConfig::default())?);
    }
    Ok(())
}

// ============================================================================
// HIGH-LEVEL ERGONOMIC RNG HANDLES & WRAPPERS
// ============================================================================

/// Zero-sized fallible handle backed by the process-wide 4-shard `ClathrateRbg256` pool.
#[derive(Clone, Copy, Debug, Default)]
pub struct GlobalClathrateRbg;

impl GlobalClathrateRbg {
    #[inline]
    pub fn fill(&mut self, dest: &mut [u8]) -> Result<(), ClathrateRbgError> {
        global_fill(dest)
    }

    #[inline]
    pub fn fill_with_alpha(
        &mut self,
        dest: &mut [u8],
        alpha: &[u8],
    ) -> Result<(), ClathrateRbgError> {
        global_fill_with_alpha(dest, alpha)
    }

    #[inline]
    pub fn fill_pr(&mut self, dest: &mut [u8], alpha: &[u8]) -> Result<(), ClathrateRbgError> {
        global_fill_pr(dest, alpha)
    }

    #[inline]
    pub fn try_f32_01(&mut self) -> Result<f32, ClathrateRbgError> {
        self.try_u32().map(u32_to_f32_01)
    }

    #[inline]
    pub fn try_f64_01(&mut self) -> Result<f64, ClathrateRbgError> {
        self.try_u64().map(u64_to_f64_01)
    }
}

impl FallibleByteSource for GlobalClathrateRbg {
    type Error = ClathrateRbgError;

    #[inline]
    fn try_fill_rng_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        global_fill(dest)
    }
}

#[cfg(feature = "rand-core")]
impl rand_core::TryRng for GlobalClathrateRbg {
    type Error = ClathrateRbgError;

    #[inline]
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.try_u32()
    }

    #[inline]
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.try_u64()
    }

    #[inline]
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        global_fill(dst)
    }
}

#[cfg(feature = "rand-core")]
impl rand_core::TryCryptoRng for GlobalClathrateRbg {}

/// Infallible RNG adapter wrapping an RBG (`ClathrateRbg256`, `ClathrateRbg512`, or `GlobalClathrateRbg`).
///
/// Provides direct `.u32()`, `.u64()`, `.uniform_u64()`, `.f64_01()`, and `.shuffle()` methods,
/// and implements `rand_core::Rng` + `rand_core::CryptoRng` (via `TryRng<Error = Infallible>`).
/// Panics if an unrecoverable OS/SP 800-90B entropy failure occurs.
#[derive(Debug, Default)]
pub struct ClathrateRng<R>(pub R);

/// Isolated `XDRBG-256` infallible RNG wrapper.
pub type ClathrateRng256 = ClathrateRng<ClathrateRbg256>;

/// Isolated `XDRBG-512` infallible RNG wrapper.
pub type ClathrateRng512 = ClathrateRng<ClathrateRbg512>;

impl ClathrateRng256 {
    pub fn new(config: ClathrateRbgConfig) -> Result<Self, ClathrateRbgError> {
        ClathrateRbg256::new(config).map(ClathrateRng)
    }
}

impl ClathrateRng512 {
    pub fn new(config: ClathrateRbgConfig) -> Result<Self, ClathrateRbgError> {
        ClathrateRbg512::new(config).map(ClathrateRng)
    }
}

impl<R: FallibleByteSource<Error = ClathrateRbgError>> ClathrateRng<R> {
    #[inline]
    pub fn inner(&self) -> &R {
        &self.0
    }

    #[inline]
    pub fn inner_mut(&mut self) -> &mut R {
        &mut self.0
    }

    #[inline]
    pub fn into_inner(self) -> R {
        self.0
    }

    #[inline]
    pub fn fill(&mut self, dest: &mut [u8]) {
        self.0
            .try_fill_rng_bytes(dest)
            .expect("clathrate unrecoverable entropy/health failure");
    }

    #[inline]
    pub fn u32(&mut self) -> u32 {
        self.0
            .try_u32()
            .expect("clathrate unrecoverable entropy/health failure")
    }

    #[inline]
    pub fn u64(&mut self) -> u64 {
        self.0
            .try_u64()
            .expect("clathrate unrecoverable entropy/health failure")
    }

    #[inline]
    pub fn u128(&mut self) -> u128 {
        self.0
            .try_u128()
            .expect("clathrate unrecoverable entropy/health failure")
    }

    #[inline]
    pub fn usize(&mut self) -> usize {
        self.0
            .try_usize()
            .expect("clathrate unrecoverable entropy/health failure")
    }

    #[inline]
    pub fn bool(&mut self) -> bool {
        self.0
            .try_bool()
            .expect("clathrate unrecoverable entropy/health failure")
    }

    #[inline]
    pub fn uniform_u32(&mut self, upper_bound: u32) -> u32 {
        self.0
            .try_uniform_u32(upper_bound)
            .expect("clathrate unrecoverable entropy/health failure")
    }

    #[inline]
    pub fn uniform_u64(&mut self, upper_bound: u64) -> u64 {
        self.0
            .try_uniform_u64(upper_bound)
            .expect("clathrate unrecoverable entropy/health failure")
    }

    #[inline]
    pub fn uniform_usize(&mut self, upper_bound: usize) -> usize {
        self.0
            .try_uniform_usize(upper_bound)
            .expect("clathrate unrecoverable entropy/health failure")
    }

    #[inline]
    pub fn f32_01(&mut self) -> f32 {
        u32_to_f32_01(self.u32())
    }

    #[inline]
    pub fn f64_01(&mut self) -> f64 {
        u64_to_f64_01(self.u64())
    }

    #[inline]
    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        self.0
            .try_shuffle(slice)
            .expect("clathrate unrecoverable entropy/health failure");
    }
}

#[cfg(feature = "rand-core")]
impl<R: FallibleByteSource<Error = ClathrateRbgError>> rand_core::TryRng for ClathrateRng<R> {
    type Error = core::convert::Infallible;

    #[inline]
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.u32())
    }

    #[inline]
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.u64())
    }

    #[inline]
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(dst);
        Ok(())
    }
}

#[cfg(feature = "rand-core")]
impl<R: FallibleByteSource<Error = ClathrateRbgError>> rand_core::TryCryptoRng for ClathrateRng<R> {}

/// Zero-sized, `Copy`, infallible global RNG handle backed by the 4-shard `ClathrateRbg256` pool.
///
/// Directly usable as an everyday RNG (`GlobalClathrateRng.u64()`, `GlobalClathrateRng.uniform_u64(100)`,
/// `GlobalClathrateRng.f64_01()`, `GlobalClathrateRng.shuffle(&mut slice)`) as well as anywhere Rust's
/// `rand_core::Rng` or `rand_core::CryptoRng` traits are expected (`&mut GlobalClathrateRng`).
#[derive(Clone, Copy, Debug, Default)]
pub struct GlobalClathrateRng;

impl GlobalClathrateRng {
    #[inline]
    pub fn fill(self, dest: &mut [u8]) {
        ClathrateRng(GlobalClathrateRbg).fill(dest);
    }

    #[inline]
    pub fn u32(self) -> u32 {
        ClathrateRng(GlobalClathrateRbg).u32()
    }

    #[inline]
    pub fn u64(self) -> u64 {
        ClathrateRng(GlobalClathrateRbg).u64()
    }

    #[inline]
    pub fn u128(self) -> u128 {
        ClathrateRng(GlobalClathrateRbg).u128()
    }

    #[inline]
    pub fn usize(self) -> usize {
        ClathrateRng(GlobalClathrateRbg).usize()
    }

    #[inline]
    pub fn bool(self) -> bool {
        ClathrateRng(GlobalClathrateRbg).bool()
    }

    #[inline]
    pub fn uniform_u32(self, upper_bound: u32) -> u32 {
        ClathrateRng(GlobalClathrateRbg).uniform_u32(upper_bound)
    }

    #[inline]
    pub fn uniform_u64(self, upper_bound: u64) -> u64 {
        ClathrateRng(GlobalClathrateRbg).uniform_u64(upper_bound)
    }

    #[inline]
    pub fn uniform_usize(self, upper_bound: usize) -> usize {
        ClathrateRng(GlobalClathrateRbg).uniform_usize(upper_bound)
    }

    #[inline]
    pub fn f32_01(self) -> f32 {
        ClathrateRng(GlobalClathrateRbg).f32_01()
    }

    #[inline]
    pub fn f64_01(self) -> f64 {
        ClathrateRng(GlobalClathrateRbg).f64_01()
    }

    #[inline]
    pub fn shuffle<T>(self, slice: &mut [T]) {
        ClathrateRng(GlobalClathrateRbg).shuffle(slice);
    }
}

#[cfg(feature = "rand-core")]
impl rand_core::TryRng for GlobalClathrateRng {
    type Error = core::convert::Infallible;

    #[inline]
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(Self::u32(*self))
    }

    #[inline]
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(Self::u64(*self))
    }

    #[inline]
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        Self::fill(*self, dst);
        Ok(())
    }
}

#[cfg(feature = "rand-core")]
impl rand_core::TryCryptoRng for GlobalClathrateRng {}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestSeed {
        byte: u8,
        credit: u64,
        reads: usize,
        fail: bool,
    }

    impl SeedSource for TestSeed {
        fn id(&self) -> &'static str {
            "test"
        }

        fn kind(&self) -> SourceKind {
            SourceKind::Physical
        }

        fn state(&self) -> HealthState {
            HealthState::Healthy
        }

        fn min_entropy_mbit_per_sample(&self) -> u32 {
            1
        }

        fn ensure_healthy(&mut self) -> Result<(), HealthError> {
            Ok(())
        }

        fn pull_healthy_batch(&mut self, dest: &mut [u8]) -> Result<(usize, u64), HealthError> {
            self.reads += 1;
            if self.fail {
                return Err(HealthError::SourceReadFailed {
                    source_id: self.id(),
                });
            }
            dest[0] = self.byte;
            Ok((1, self.credit))
        }
    }

    #[test]
    fn mix_only_input_cannot_satisfy_credit_or_extend_collection() {
        use clathrate_core::EntropyAccumulator;

        let mut supplemental = TestSeed {
            byte: 7,
            credit: u64::MAX,
            reads: 0,
            fail: false,
        };
        let mut out = [0; 64];
        let mut mixed = MixOnly {
            source: &mut supplemental,
            failed: false,
        };
        assert_eq!(
            EntropyAccumulator::collect_conditioned_seed(
                &mut [&mut mixed],
                1,
                QuorumPolicy::default(),
                b"test",
                &mut out,
            ),
            Err(HealthError::InsufficientEntropy {
                collected_mbit: 0,
                required_mbit: 1,
            }),
        );
        assert_eq!(supplemental.reads, 1);
        assert_eq!(out, [0; 64]);
    }

    #[test]
    fn healthy_supplement_changes_seed_but_failed_supplement_is_omitted() {
        use clathrate_core::EntropyAccumulator;

        let collect = |include_optional, fail| {
            let mut os = TestSeed {
                byte: 1,
                credit: 480_000,
                reads: 0,
                fail: false,
            };
            let mut supplemental = TestSeed {
                byte: 2,
                credit: 480_000,
                reads: 0,
                fail,
            };
            let mut mixed = MixOnly {
                source: &mut supplemental,
                failed: false,
            };
            let mut out = [0; 64];
            let mut sources: [&mut dyn SeedSource; 2] = [&mut os, &mut mixed];
            assert_eq!(
                EntropyAccumulator::collect_conditioned_seed(
                    &mut sources[..1 + usize::from(include_optional)],
                    480_000,
                    QuorumPolicy::default(),
                    b"test",
                    &mut out,
                ),
                Ok(480_000),
            );
            out
        };
        assert_ne!(collect(true, false), collect(false, false));
        assert_eq!(collect(true, true), collect(false, false));
    }

    #[test]
    fn os_credit_only_rejects_strict_hybrid_and_seeds_on_first_use() {
        assert!(matches!(
            ClathrateRbg256::new_lazy_os_credit_only(ClathrateRbgConfig::strict_hybrid()),
            Err(ClathrateRbgError::Health(HealthError::InvalidConfig(_)))
        ));
        let mut rng =
            ClathrateRbg256::new_lazy_os_credit_only(ClathrateRbgConfig::default()).unwrap();
        assert_eq!(rng.reseed_count(), 0);
        rng.generate(&mut [0; 32], &[]).unwrap();
        assert_eq!(rng.reseed_count(), 1);
        rng.reseed_with_alpha(&[]).unwrap();
        assert_eq!(rng.reseed_count(), 2);
    }

    #[test]
    #[cfg(not(miri))]
    fn global_pool_skips_poisoned_shards_and_reports_exhaustion() {
        // Poisoning the real static pool must not affect unrelated tests.
        const CHILD: &str = "CLATHRATE_S5_POISON_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "engine::tests::global_pool_skips_poisoned_shards_and_reports_exhaustion",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
                "{output:?}"
            );
            return;
        }
        let shards = &global_pool().shards;
        let home = current_thread_home_shard();
        for offset in 0..GLOBAL_POOL_SHARDS {
            let shard = &shards[(home + offset) % GLOBAL_POOL_SHARDS];
            assert!(
                std::panic::catch_unwind(|| {
                    let _guard = shard.lock().unwrap();
                    panic!("intentional shard poison");
                })
                .is_err()
            );
            assert!(shard.is_poisoned());
            if offset + 1 < GLOBAL_POOL_SHARDS {
                global_fill(&mut [0; 32]).unwrap();
                assert!(
                    shards[(home + offset + 1) % GLOBAL_POOL_SHARDS]
                        .lock()
                        .unwrap()
                        .is_some()
                );
            }
        }
        assert_eq!(
            global_fill(&mut [0; 32]),
            Err(ClathrateRbgError::GlobalPoolPoisoned)
        );
        assert_eq!(global_reseed(), Err(ClathrateRbgError::GlobalPoolPoisoned));
    }

    #[test]
    fn clathrate_rbg_256_and_512_generate_auto_reseed_and_pr() {
        let cfg = ClathrateRbgConfig {
            max_calls_between_reseeds: 2,
            ..Default::default()
        };

        let mut rbg256 = ClathrateRbg256::new(cfg).unwrap();
        assert_eq!(rbg256.reseed_count(), 1);

        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        let mut c = [0u8; 64];
        rbg256.generate(&mut a, b"ctx-a").unwrap();
        rbg256.generate(&mut b, b"ctx-b").unwrap();
        // 3rd call hits max_calls_between_reseeds == 2 and transparently auto-reseeds
        rbg256.generate(&mut c, b"ctx-c").unwrap();
        assert_eq!(rbg256.reseed_count(), 2);
        assert_ne!(a, b);
        assert_ne!(b, c);

        // Prediction-resistant generate forces an immediate fresh reseed
        let mut pr_out = [0u8; 64];
        rbg256.generate_pr(&mut pr_out, b"ml-dsa-keygen").unwrap();
        assert_eq!(rbg256.reseed_count(), 3);
        assert_ne!(pr_out, [0u8; 64]);

        // Verify strict_hybrid quorum (requires OS + live physical CpuJitterSource/CpuHwRngSource)
        if CpuJitterSource::is_available() {
            let mut strict = ClathrateRbg256::new(ClathrateRbgConfig::strict_hybrid()).unwrap();
            let mut hybrid_out = [0u8; 64];
            strict.generate(&mut hybrid_out, b"strict-hybrid").unwrap();
            assert_ne!(hybrid_out, [0u8; 64]);
        }

        // Verify XDRBG-512 engine
        let mut rbg512 = ClathrateRbg512::new(ClathrateRbgConfig::default()).unwrap();
        let mut out512 = [0u8; 512];
        rbg512.generate(&mut out512, b"slh-dsa-256f").unwrap();
        assert_ne!(out512, [0u8; 512]);
    }

    #[test]
    fn global_sharded_pool_multithreaded_stress() {
        let mut handles = Vec::new();
        for tid in 0..8usize {
            handles.push(std::thread::spawn(move || {
                let mut out = [0u8; 48];
                global_fill(&mut out).unwrap();
                assert_ne!(out, [0u8; 48]);
                let mut out_alpha = [0u8; 48];
                global_fill_with_alpha(&mut out_alpha, &[tid as u8; 8]).unwrap();
                assert_ne!(out, out_alpha);
                out
            }));
        }
        let results: Vec<[u8; 48]> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for i in 0..results.len() {
            for j in (i + 1)..results.len() {
                assert_ne!(results[i], results[j]);
            }
        }
        global_reseed().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unix_fork_auto_heals_and_diverges_parent_and_child_streams() {
        // Instantiate RBG BEFORE fork() so child inherits either wiped page (Linux)
        // or copy-on-write page with stale PID + FORK_EPOCH (macOS/BSD).
        let mut rbg = ClathrateRbg256::new(ClathrateRbgConfig::default()).unwrap();
        let initial_reseeds = rbg.reseed_count();

        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork() failed");

        if pid == 0 {
            // Child process: close read end, generate 32 bytes with FIXED explicit alpha
            // (so ambient timestamp cannot mask a failure to re-instantiate!), write to pipe, _exit.
            unsafe {
                let _ = libc::close(fds[0]);
            }
            let mut child_out = [0u8; 32];
            let ok = rbg.generate(&mut child_out, b"fixed-fork-alpha").is_ok()
                && rbg.reseed_count() > initial_reseeds;
            if ok {
                let mut written = 0usize;
                while written < 32 {
                    let rc = unsafe {
                        libc::write(
                            fds[1],
                            child_out[written..].as_ptr().cast::<libc::c_void>(),
                            32 - written,
                        )
                    };
                    if rc <= 0 {
                        unsafe { libc::_exit(2) };
                    }
                    written += rc as usize;
                }
                unsafe {
                    let _ = libc::close(fds[1]);
                    libc::_exit(0);
                }
            } else {
                unsafe { libc::_exit(1) };
            }
        }

        // Parent process
        unsafe {
            let _ = libc::close(fds[1]);
        }
        let mut parent_out = [0u8; 32];
        rbg.generate(&mut parent_out, b"fixed-fork-alpha").unwrap();
        assert_eq!(rbg.reseed_count(), initial_reseeds);

        let mut child_out = [0u8; 32];
        let mut read_total = 0usize;
        while read_total < 32 {
            let rc = unsafe {
                libc::read(
                    fds[0],
                    child_out[read_total..].as_mut_ptr().cast::<libc::c_void>(),
                    32 - read_total,
                )
            };
            assert!(rc > 0, "short read from forked child");
            read_total += rc as usize;
        }
        unsafe {
            let _ = libc::close(fds[0]);
        }

        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(waited, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);

        assert_ne!(child_out, [0u8; 32]);
        assert_ne!(parent_out, child_out);
    }
}
