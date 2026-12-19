// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

//! Fault injection, output divergence and statistical modulo-bias checks.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use clathrate_core::{
    EntropySource, HealthError, HealthFailureReason, HealthState, MonitoredSource, QuorumPolicy,
    RbgRngExt, SeedSource, Sha3_512, SourceKind, SourceReadError, Xdrbg256, Xdrbg512,
    instantiate_xdrbg256_from_sources, instantiate_xdrbg512_from_sources,
};
use clathrate_sys::{ClathrateRbg256, ClathrateRbgConfig, ClathrateRbgError, CpuJitterSource};

/// Simulates a silently backdoored OS / hypervisor CSPRNG (`virtio-rng` / `Dual_EC`-style):
/// outputs statistically uniform bytes that pass every SP 800-90B health test (`RCT` & `APT`),
/// yet are 100% deterministic from an attacker-known master key `attacker_key`.
struct BackdooredOsSource {
    stream: Xdrbg256,
}

impl BackdooredOsSource {
    fn new(attacker_key: [u8; 48]) -> Self {
        let mut stream = Xdrbg256::new_unseeded();
        stream
            .instantiate(&attacker_key, b"attacker-known-hypervisor-seed")
            .unwrap();
        Self { stream }
    }
}

impl EntropySource for BackdooredOsSource {
    fn id(&self) -> &'static str {
        "simulated-backdoored-os"
    }

    fn kind(&self) -> SourceKind {
        SourceKind::NonPhysical
    }

    fn min_entropy_mbit_per_sample(&self) -> u32 {
        7_500
    }

    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
        self.stream
            .generate(dest, &[])
            .map(|()| dest.len())
            .map_err(|_| SourceReadError)
    }
}

/// Physical mock noise source whose health can be switched dynamically at runtime:
/// `0` = Healthy, `1` = Stuck (`0x00`), `2` = Alternating bias (`0x55` every other byte -> evades RCT).
struct FaultInjectablePhysicalSource {
    id: &'static str,
    mode: Arc<AtomicU8>,
    state: u64,
    phase: bool,
}

impl FaultInjectablePhysicalSource {
    fn new(id: &'static str, seed: u64, mode: Arc<AtomicU8>) -> Self {
        Self {
            id,
            mode,
            state: seed,
            phase: false,
        }
    }
}

impl EntropySource for FaultInjectablePhysicalSource {
    fn id(&self) -> &'static str {
        self.id
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Physical
    }

    fn min_entropy_mbit_per_sample(&self) -> u32 {
        6_000
    }

    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
        let current_mode = self.mode.load(Ordering::Relaxed);
        for slot in dest.iter_mut() {
            match current_mode {
                1 => *slot = 0x00,
                2 => {
                    self.phase = !self.phase;
                    if self.phase {
                        *slot = 0x55;
                    } else {
                        self.state = self
                            .state
                            .wrapping_mul(6364136223846793005)
                            .wrapping_add(1442695040888963407);
                        let b = (self.state >> 56) as u8;
                        *slot = if b == 0x55 { 0x56 } else { b };
                    }
                }
                _ => {
                    self.state = self
                        .state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    *slot = (self.state >> 56) as u8;
                }
            }
        }
        Ok(dest.len())
    }
}

fn hamming_distance(a: &[u8], b: &[u8]) -> u32 {
    a.iter()
        .zip(b.iter())
        .map(|(&x, &y)| (x ^ y).count_ones())
        .sum()
}

/// Checks divergence with a repeated mock OS stream, not entropy or compromise resistance.
#[test]
fn mock_os_stream_diverges_with_live_jitter() {
    const ATTACKER_KNOWN_KEY: [u8; 48] = [0xA7u8; 48];

    // Baseline: A single-source DRBG seeded solely from the compromised OS stream is
    // 100% reproducible by the attacker.
    let mut single_run1 = BackdooredOsSource::new(ATTACKER_KNOWN_KEY);
    let mut single_run2 = BackdooredOsSource::new(ATTACKER_KNOWN_KEY);
    let mut naive_seed_1 = [0u8; 48];
    let mut naive_seed_2 = [0u8; 48];
    single_run1.pull_raw_bytes(&mut naive_seed_1).unwrap();
    single_run2.pull_raw_bytes(&mut naive_seed_2).unwrap();
    assert_eq!(
        naive_seed_1, naive_seed_2,
        "single-source DRBG is 100% predictable under OS/hypervisor compromise"
    );

    if !CpuJitterSource::is_available() {
        return;
    }

    // clathrate strict hybrid quorum: same compromised OS stream + live physical CpuJitterSource
    let strict_quorum = QuorumPolicy {
        min_healthy_sources: 2,
        require_physical_source: true,
    };

    let mut os_1 =
        MonitoredSource::with_standard_health(BackdooredOsSource::new(ATTACKER_KNOWN_KEY)).unwrap();
    let mut jitter_1 = MonitoredSource::with_standard_health(CpuJitterSource::new()).unwrap();
    let mut drbg256_run1 = Xdrbg256::new_unseeded();
    instantiate_xdrbg256_from_sources(
        &mut drbg256_run1,
        &mut [&mut os_1, &mut jitter_1],
        strict_quorum,
        b"ml-kem-1024-keygen",
    )
    .unwrap();

    let mut os_2 =
        MonitoredSource::with_standard_health(BackdooredOsSource::new(ATTACKER_KNOWN_KEY)).unwrap();
    let mut jitter_2 = MonitoredSource::with_standard_health(CpuJitterSource::new()).unwrap();
    let mut drbg256_run2 = Xdrbg256::new_unseeded();
    instantiate_xdrbg256_from_sources(
        &mut drbg256_run2,
        &mut [&mut os_2, &mut jitter_2],
        strict_quorum,
        b"ml-kem-1024-keygen",
    )
    .unwrap();

    let mut pqc_key_1 = [0u8; 64]; // 512 bits
    let mut pqc_key_2 = [0u8; 64];
    drbg256_run1.generate(&mut pqc_key_1, &[]).unwrap();
    drbg256_run2.generate(&mut pqc_key_2, &[]).unwrap();

    assert_ne!(pqc_key_1, pqc_key_2);
    let hd = hamming_distance(&pqc_key_1, &pqc_key_2);
    assert!(
        (180..=332).contains(&hd),
        "expected ~50% bit avalanche between runs, got Hamming distance {hd}/512"
    );

    // XDRBG-512 smoke check only.
    let mut drbg512 = Xdrbg512::new_unseeded();
    instantiate_xdrbg512_from_sources(
        &mut drbg512,
        &mut [&mut os_1, &mut jitter_1],
        strict_quorum,
        b"slh-dsa-256f",
    )
    .unwrap();
    let mut key512 = [0u8; 96];
    drbg512.generate(&mut key512, &[]).unwrap();
    assert_ne!(key512, [0u8; 96]);
}

/// PROOF 2: Fail-Closed Quorum Protection vs. Zero-Downtime 3-Source Failover Under Live Faults.
#[test]
fn proof_2_live_hardware_degradation_fail_closed_and_failover() {
    let fault_a = Arc::new(AtomicU8::new(0));
    let mut rbg = ClathrateRbg256::new_lazy(ClathrateRbgConfig {
        quorum: QuorumPolicy {
            min_healthy_sources: 2,
            require_physical_source: true,
        },
        ..Default::default()
    })
    .unwrap();

    // Build an isolated 2-source setup directly to test strict fail-closed behavior
    let mut os_src =
        MonitoredSource::with_standard_health(BackdooredOsSource::new([0x11u8; 48])).unwrap();
    let mut phys_a = MonitoredSource::with_standard_health(FaultInjectablePhysicalSource::new(
        "usb-trng-a",
        0x1234_5678_9ABC_DEF0,
        Arc::clone(&fault_a),
    ))
    .unwrap();

    let strict_two = QuorumPolicy {
        min_healthy_sources: 2,
        require_physical_source: true,
    };

    let mut drbg = Xdrbg256::new_unseeded();
    instantiate_xdrbg256_from_sources(
        &mut drbg,
        &mut [&mut os_src, &mut phys_a],
        strict_two,
        b"init",
    )
    .unwrap();

    // 2a. Inject a live hardware stuck-at-zero fault (mode = 1) mid-window (at window_pos = 64):
    // Caught within 10 bytes on the very next reseed regardless of APT window position!
    fault_a.store(1, Ordering::Relaxed);
    let err = clathrate_core::reseed_xdrbg256_from_sources(
        &mut drbg,
        &mut [&mut os_src, &mut phys_a],
        strict_two,
        b"reseed-after-stuck-fault",
    )
    .unwrap_err();

    assert_eq!(
        phys_a.state(),
        HealthState::Quarantined(HealthFailureReason::RctPermanent)
    );
    assert_eq!(
        err,
        HealthError::QuorumNotMet {
            healthy_contributors: 1,
            min_required: 2,
        }
    );

    // 2b. Also prove APT catches a subtle RCT-evading alternating bias (mode = 2: 0 consecutive repeats)
    // once a 512-sample APT window anchors on the biased symbol:
    let fault_alt = Arc::new(AtomicU8::new(0));
    let mut phys_alt = MonitoredSource::with_standard_health(FaultInjectablePhysicalSource::new(
        "oscillating-trng",
        0xCAFE_BABE_1234_5678,
        Arc::clone(&fault_alt),
    ))
    .unwrap();
    phys_alt.ensure_healthy().unwrap(); // 1,024 samples == 2 exact 512-sample windows -> window_pos == 0!
    fault_alt.store(2, Ordering::Relaxed);
    let err_apt = clathrate_core::reseed_xdrbg256_from_sources(
        &mut drbg,
        &mut [&mut os_src, &mut phys_alt],
        strict_two,
        b"reseed-after-alternating-bias",
    )
    .unwrap_err();
    assert_eq!(
        phys_alt.state(),
        HealthState::Quarantined(HealthFailureReason::AptPermanent)
    );
    assert_eq!(
        err_apt,
        HealthError::QuorumNotMet {
            healthy_contributors: 1,
            min_required: 2,
        }
    );

    // Now add a redundant healthy physical source B (3 sources total, quorum = 2 + physical):
    // Even with Source A permanently quarantined, collection succeeds seamlessly via OS + Source B!
    let fault_b = Arc::new(AtomicU8::new(0));
    let mut phys_b = MonitoredSource::with_standard_health(FaultInjectablePhysicalSource::new(
        "hsm-trng-b",
        0xFEDC_BA98_7654_3210,
        fault_b,
    ))
    .unwrap();

    let credited = clathrate_core::reseed_xdrbg256_from_sources(
        &mut drbg,
        &mut [&mut os_src, &mut phys_a, &mut phys_b],
        strict_two,
        b"resilient-failover",
    )
    .unwrap();
    assert!(credited >= clathrate_core::XDRBG256_RESEED_TARGET_MBIT);

    // Also verify custom source attachment on high-level ClathrateRbg256
    rbg.add_seed_source(Box::new(phys_b)).unwrap();
    let mut out = [0xFFu8; 64];
    rbg.generate_pr(&mut out, b"hybrid-custom").unwrap();
    assert_ne!(out, [0u8; 64]);

    // Verify invalid alpha wipes caller buffer and returns error
    let err_alpha = rbg.generate(&mut out, &[0xAAu8; 85]).unwrap_err();
    assert!(matches!(err_alpha, ClathrateRbgError::Drbg(_)));
    assert_eq!(out, [0u8; 64]);
}

/// PROOF 3: Statistical Chi-Squared Proof of Zero Modulo Bias at Adversarial Bounds.
///
/// At `B = 3 * 2^30` (`0xC000_0000`, 75% of `2^32`), partitioning `[0, B)` into 3 equal
/// buckets of width `2^30`:
/// - Naive `word % B` wraps the upper `2^30` quarter into Bucket 0, giving `[50%, 25%, 25%]`
///   and a catastrophic `chi^2 > 5,000`.
/// - `clathrate`'s Lemire rejection sampler (`try_uniform_u32(B)`) achieves `[33.3%, 33.3%, 33.3%]`
///   with `chi^2 < 18.42` (`p > 0.0001` for `df = 2`).
#[test]
fn proof_3_chi_squared_modulo_bias_elimination() {
    const BUCKET_WIDTH: u32 = 1u32 << 30;
    const ADVERSARIAL_BOUND: u32 = 3 * BUCKET_WIDTH; // 0xC000_0000
    const SAMPLES: usize = 60_000;
    const EXPECTED_PER_BUCKET: f64 = (SAMPLES / 3) as f64; // 20,000.0

    // Deterministic, reproducible seed via SHA3-512
    let seed = Sha3_512::digest(b"clathrate-chi-squared-proof-seed-v1");

    let mut drbg_naive = Xdrbg256::new_unseeded();
    drbg_naive.instantiate(&seed[..48], b"naive-mod").unwrap();

    let mut drbg_lemire = Xdrbg256::new_unseeded();
    drbg_lemire.instantiate(&seed[..48], b"naive-mod").unwrap();

    let mut counts_naive = [0usize; 3];
    let mut counts_lemire = [0usize; 3];

    for _ in 0..SAMPLES {
        let raw = drbg_naive.try_u32().unwrap();
        let biased = raw % ADVERSARIAL_BOUND;
        counts_naive[(biased / BUCKET_WIDTH) as usize] += 1;

        let unbiased = drbg_lemire.try_uniform_u32(ADVERSARIAL_BOUND).unwrap();
        counts_lemire[(unbiased / BUCKET_WIDTH) as usize] += 1;
    }

    let chi2 = |counts: &[usize; 3]| -> f64 {
        counts
            .iter()
            .map(|&obs| {
                let diff = (obs as f64) - EXPECTED_PER_BUCKET;
                (diff * diff) / EXPECTED_PER_BUCKET
            })
            .sum()
    };

    let chi2_naive = chi2(&counts_naive);
    let chi2_lemire = chi2(&counts_lemire);

    // Naive modulo is catastrophically biased (~7,500 chi^2)
    assert!(
        chi2_naive > 5_000.0,
        "expected catastrophic modulo bias for `raw % bound`, got chi^2 = {chi2_naive:.2}"
    );
    // Lemire rejection is statistically indistinguishable from ideal uniform (df=2, alpha=1e-4 -> 18.42)
    assert!(
        chi2_lemire < 18.42,
        "expected unbiased uniform distribution, got chi^2 = {chi2_lemire:.2} (counts = {counts_lemire:?})"
    );
}
