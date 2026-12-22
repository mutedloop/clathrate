// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Sprint 4 (`S4`) Source-Model Contracts, Algebraic Folding Analysis, Health-Test Scope
//! Limits, and Opt-In Raw-Noise / Restart Capture Harness (`clathrate-sys`).
//!
//! Without `CLATHRATE_S4_RAW_CAPTURE_DIR`, no capture files are written.
//!
//! Setting `CLATHRATE_S4_RAW_CAPTURE_DIR=/path/to/dir` runs the isolated non-production
//! raw-noise capture protocol directly against `CpuJitterSource::pull_raw_bytes` (bypassing
//! `SHA3-512` conditioning and `XDRBG`) to emit `1,000,000`-sample binary files for official
//! NIST `SP800-90B_EntropyAssessment` (`ea_non_iid`, `ea_iid`, `ea_restart`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use clathrate_core::{
    EntropySource, HealthConfig, HealthError, HealthFailureReason, HealthState,
    MAX_ACCUMULATOR_SOURCES, MonitoredSource, QuorumPolicy, SampleAlphabet, SampleWidth,
    SeedSource, SourceKind, SourceReadError, Sp90bHealthMonitor, Xdrbg256,
    instantiate_xdrbg256_from_sources,
};
use clathrate_sys::{
    ClathrateRbg256, ClathrateRbg512, ClathrateRbgConfig, ClathrateRbgError, CpuHwRngSource,
    CpuJitterSource, OsEntropySource, OsPlatform, PlatformHooks,
};

#[inline]
fn fold_64_subrounds(deltas: &[u64; 64]) -> u64 {
    let mut fold = 0u64;
    for &d in deltas {
        fold = fold.rotate_left(1) ^ d;
    }
    fold
}

#[inline]
fn xor_fold_u64_to_u8(w: u64) -> u8 {
    let b = w.to_le_bytes();
    b[0] ^ b[1] ^ b[2] ^ b[3] ^ b[4] ^ b[5] ^ b[6] ^ b[7]
}

fn arch_advertises_hw_rng() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("rdseed")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("rand")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Pure-Rust `#![forbid(unsafe_code)]` FIPS 180-4 SHA-256 digest matching `shasum -a 256`
/// and NIST `SP800-90B_EntropyAssessment` (`ea_non_iid` / `ea_iid` / `ea_restart`) file hashes.
fn sha256_digest(data: &[u8]) -> [u8; 32] {
    const H0: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let compress = |state: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes(chunk.try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (dst, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *dst = dst.wrapping_add(add);
        }
    };

    let mut state = H0;
    let mut chunks = data.chunks_exact(64);
    for blk in &mut chunks {
        compress(&mut state, blk.try_into().unwrap());
    }
    let rem = chunks.remainder();
    let bit_len = (data.len() as u64) * 8;
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() < 56 {
        tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
        compress(&mut state, tail[..64].try_into().unwrap());
    } else {
        tail[120..128].copy_from_slice(&bit_len.to_be_bytes());
        compress(&mut state, tail[..64].try_into().unwrap());
        compress(&mut state, tail[64..128].try_into().unwrap());
    }

    let mut out = [0u8; 32];
    for (i, word) in state.into_iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha256_digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn write_tracked_bin(
    out_dir: &Path,
    manifest: &mut BTreeMap<String, String>,
    name: &str,
    data: &[u8],
) {
    let path = out_dir.join(name);
    assert_eq!(data.len(), 1_000_000, "incomplete dataset {name}");
    File::create_new(&path)
        .and_then(|mut f| f.write_all(data))
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", path.display()));
    let prev = manifest.insert(name.to_owned(), sha256_hex(data));
    assert!(prev.is_none(), "duplicate exported filename {name}");
}

#[test]
fn source_model_descriptors_alignment_and_host_capability_contracts() {
    // 1. OsEntropySource descriptor & zero-length contract
    let mut os_src = OsEntropySource::new();
    assert_eq!(os_src.id(), "os-csprng");
    assert_eq!(os_src.kind(), SourceKind::NonPhysical);
    assert_eq!(os_src.alphabet(), SampleAlphabet::NonBinary);
    assert_eq!(os_src.sample_width(), SampleWidth::U8);
    assert_eq!(
        os_src.min_entropy_mbit_per_sample(),
        OsEntropySource::DEFAULT_MIN_ENTROPY_MBIT
    );
    assert_eq!(OsEntropySource::DEFAULT_MIN_ENTROPY_MBIT, 7_500);
    assert_eq!(
        OsEntropySource::with_min_entropy_mbit(6_250).min_entropy_mbit_per_sample(),
        6_250
    );
    assert_eq!(os_src.pull_raw_bytes(&mut []), Err(SourceReadError));

    // 2. CpuJitterSource descriptor & U64 sample-alignment contracts
    let mut jitter_src = CpuJitterSource::new();
    assert_eq!(jitter_src.id(), "cpu-exec-jitter");
    assert_eq!(jitter_src.kind(), SourceKind::Physical);
    assert_eq!(jitter_src.alphabet(), SampleAlphabet::NonBinary);
    assert_eq!(jitter_src.sample_width(), SampleWidth::U64);
    assert_eq!(
        jitter_src.min_entropy_mbit_per_sample(),
        CpuJitterSource::DEFAULT_MIN_ENTROPY_MBIT
    );
    assert_eq!(CpuJitterSource::DEFAULT_MIN_ENTROPY_MBIT, 500);
    assert_eq!(
        CpuJitterSource::with_min_entropy_mbit(250).min_entropy_mbit_per_sample(),
        250
    );
    assert_eq!(jitter_src.pull_raw_bytes(&mut []), Err(SourceReadError));
    assert_eq!(
        jitter_src.pull_raw_bytes(&mut [0xAAu8; 7]),
        Err(SourceReadError)
    );

    if CpuJitterSource::is_available() {
        let mut unaligned = [0xA5u8; 15];
        let n = jitter_src.pull_raw_bytes(&mut unaligned).unwrap();
        assert_eq!(n, 8, "raw U64 pull must fill exact 8-byte aligned prefix");
        assert_eq!(
            &unaligned[8..],
            &[0xA5u8; 7],
            "trailing unaligned bytes must remain untouched on raw pull"
        );

        let mut monitored_jitter =
            MonitoredSource::with_standard_health(CpuJitterSource::new()).unwrap();
        monitored_jitter.ensure_healthy().unwrap();
        let mut unaligned_batch = [0xCCu8; 15];
        let (bytes, credited) = monitored_jitter
            .pull_healthy_batch(&mut unaligned_batch)
            .unwrap();
        assert_eq!((bytes, credited), (8, 500));
        assert_eq!(&unaligned_batch[8..], &[0xCCu8; 7]);

        let mut sub_sample_batch = [0xCCu8; 7];
        assert!(matches!(
            monitored_jitter.pull_healthy_batch(&mut sub_sample_batch),
            Err(HealthError::InvalidConfig(_))
        ));
    }

    // 3. CpuHwRngSource descriptor & fail-closed behavior when unavailable
    let mut hw_src = CpuHwRngSource::new();
    assert_eq!(hw_src.id(), "cpu-hw-rng");
    assert_eq!(hw_src.kind(), SourceKind::Physical);
    assert_eq!(hw_src.alphabet(), SampleAlphabet::NonBinary);
    assert_eq!(hw_src.sample_width(), SampleWidth::U64);
    assert_eq!(
        hw_src.min_entropy_mbit_per_sample(),
        CpuHwRngSource::DEFAULT_MIN_ENTROPY_MBIT
    );
    assert_eq!(CpuHwRngSource::DEFAULT_MIN_ENTROPY_MBIT, 4_000);
    assert_eq!(
        CpuHwRngSource::with_min_entropy_mbit(2_000).min_entropy_mbit_per_sample(),
        2_000
    );
    assert_eq!(hw_src.pull_raw_bytes(&mut []), Err(SourceReadError));
    assert_eq!(
        hw_src.pull_raw_bytes(&mut [0xBBu8; 7]),
        Err(SourceReadError)
    );

    if !arch_advertises_hw_rng() {
        assert!(
            !CpuHwRngSource::is_available(),
            "CPU without RDSEED/FEAT_RNG must report CpuHwRngSource unavailable"
        );
        let mut dirty = [0x5Au8; 16];
        assert_eq!(hw_src.pull_raw_bytes(&mut dirty), Err(SourceReadError));
        assert_eq!(
            dirty, [0u8; 16],
            "unavailable CpuHwRngSource must zeroize destination buffer on error"
        );

        let mut mon_hw = MonitoredSource::with_standard_health(CpuHwRngSource::new()).unwrap();
        assert_eq!(
            mon_hw.ensure_healthy(),
            Err(HealthError::SourceReadFailed {
                source_id: "cpu-hw-rng",
            })
        );
    } else {
        // ARMv8.5-A `RNDRRS` (`s3_3_c2_c4_1`, DDI 0487 §D23.2.152) and x86 `RDSEED`
        // (Intel SDM Vol. 1 §7.3.17.2) force hardware TRNG reseeding / conditioner draws
        // that legitimately underflow (`PSTATE.Z = 1` / `CF = 0`) across `CpuHwRngSource`'s
        // non-blocking 1,024-spin retry loop under back-to-back or shared-VM contention.
        let mut dirty = [0x5Au8; 16];
        match hw_src.pull_raw_bytes(&mut dirty) {
            Ok(n) => assert_eq!(n, 16),
            Err(SourceReadError) => assert_eq!(
                dirty, [0u8; 16],
                "transiently depleted CpuHwRngSource must zeroize destination buffer on error"
            ),
        }

        let mut unaligned = [0xA5u8; 15];
        match hw_src.pull_raw_bytes(&mut unaligned) {
            Ok(n) => {
                assert_eq!(n, 8, "raw U64 pull must fill exact 8-byte aligned prefix");
                assert_eq!(
                    &unaligned[8..],
                    &[0xA5u8; 7],
                    "trailing unaligned bytes must remain untouched on raw pull"
                );
            }
            Err(SourceReadError) => assert_eq!(
                unaligned, [0u8; 15],
                "transiently depleted CpuHwRngSource must zeroize full buffer on error"
            ),
        }

        let mut mon_hw = MonitoredSource::with_standard_health(CpuHwRngSource::new()).unwrap();
        match mon_hw.ensure_healthy() {
            Ok(()) => assert_eq!(mon_hw.state(), HealthState::Healthy),
            Err(HealthError::SourceReadFailed { source_id }) => {
                assert_eq!(source_id, "cpu-hw-rng");
                assert!(
                    !matches!(mon_hw.state(), HealthState::Quarantined(_)),
                    "transient hardware TRNG underflow must not permanently quarantine source"
                );
            }
            other => {
                panic!("unexpected MonitoredSource<CpuHwRngSource> startup outcome: {other:?}")
            }
        }
    }
}

struct CustomAuxSource {
    id: &'static str,
    kind: SourceKind,
    width: SampleWidth,
    h_mbit: u32,
    stuck: bool,
    state: u64,
}

impl EntropySource for CustomAuxSource {
    fn id(&self) -> &'static str {
        self.id
    }

    fn kind(&self) -> SourceKind {
        self.kind
    }

    fn sample_width(&self) -> SampleWidth {
        self.width
    }

    fn min_entropy_mbit_per_sample(&self) -> u32 {
        self.h_mbit
    }

    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
        if dest.is_empty() {
            return Err(SourceReadError);
        }
        for slot in dest.iter_mut() {
            if self.stuck {
                *slot = 0x42;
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

#[test]
fn quorum_profiles_custom_source_limits_and_zero_credit_health_gating() {
    let def_cfg = ClathrateRbgConfig::default();
    assert_eq!(def_cfg.quorum.min_healthy_sources, 1);
    assert!(!def_cfg.quorum.require_physical_source);

    let strict_cfg = ClathrateRbgConfig::strict_hybrid();
    assert_eq!(strict_cfg.quorum.min_healthy_sources, 2);
    assert!(strict_cfg.quorum.require_physical_source);

    let min_builtins = 1 + usize::from(CpuJitterSource::is_available());
    let max_builtins = min_builtins + usize::from(arch_advertises_hw_rng());
    let guaranteed_custom = MAX_ACCUMULATOR_SOURCES - max_builtins;

    let make_custom_aux = |seed: u64| {
        Box::new(
            MonitoredSource::with_standard_health(CustomAuxSource {
                id: "custom-aux",
                kind: SourceKind::NonPhysical,
                width: SampleWidth::U8,
                h_mbit: 0,
                stuck: false,
                state: seed,
            })
            .unwrap(),
        )
    };

    let mut rbg256 = ClathrateRbg256::new_lazy(def_cfg).unwrap();
    let mut rbg512 = ClathrateRbg512::new_lazy(def_cfg).unwrap();
    for idx in 0..guaranteed_custom {
        rbg256
            .add_seed_source(make_custom_aux((idx as u64) + 1))
            .unwrap();
        rbg512
            .add_seed_source(make_custom_aux((idx as u64) + 101))
            .unwrap();
    }

    // On CPUs advertising RDSEED/FEAT_RNG, `SourceBundle::new()` inside `new_lazy` attaches
    // `CpuHwRngSource` iff its point-in-time 1,024-spin probe succeeded (`max_builtins`), or
    // omits it on transient TRNG underflow (`min_builtins`, leaving 1 open custom slot).
    if max_builtins > min_builtins {
        match rbg256.add_seed_source(make_custom_aux(901)) {
            Ok(()) => {}
            Err(err) => assert_eq!(
                err,
                ClathrateRbgError::TooManyCustomSources {
                    max: MAX_ACCUMULATOR_SOURCES,
                }
            ),
        }
        match rbg512.add_seed_source(make_custom_aux(902)) {
            Ok(()) => {}
            Err(err) => assert_eq!(
                err,
                ClathrateRbgError::TooManyCustomSources {
                    max: MAX_ACCUMULATOR_SOURCES,
                }
            ),
        }
    }

    assert_eq!(
        rbg256.add_seed_source(make_custom_aux(999)),
        Err(ClathrateRbgError::TooManyCustomSources {
            max: MAX_ACCUMULATOR_SOURCES,
        })
    );
    assert_eq!(
        rbg512.add_seed_source(make_custom_aux(1000)),
        Err(ClathrateRbgError::TooManyCustomSources {
            max: MAX_ACCUMULATOR_SOURCES,
        })
    );

    let mut cap_out256 = [0u8; 32];
    let mut cap_out512 = [0u8; 64];
    rbg256
        .generate(&mut cap_out256, b"max-sources-256")
        .unwrap();
    rbg512
        .generate(&mut cap_out512, b"max-sources-512")
        .unwrap();
    assert_ne!(cap_out256, [0u8; 32]);
    assert_ne!(cap_out512, [0u8; 64]);

    // Stuck 0-mbit auxiliary source MUST still be quarantined by SP 800-90B startup health tests
    // (`effective_h = 250 mbit`) and contribute zero entropy credit when healthy.
    let mut stuck_zero = MonitoredSource::with_standard_health(CustomAuxSource {
        id: "stuck-zero-credit",
        kind: SourceKind::NonPhysical,
        width: SampleWidth::U8,
        h_mbit: 0,
        stuck: true,
        state: 0,
    })
    .unwrap();
    assert_eq!(
        stuck_zero.ensure_healthy(),
        Err(HealthError::SourceQuarantined {
            source_id: "stuck-zero-credit",
            reason: HealthFailureReason::StartupFailed,
        })
    );

    // Healthy 0-credit source alone cannot satisfy positive seed min-entropy target
    let mut healthy_zero = MonitoredSource::with_standard_health(CustomAuxSource {
        id: "healthy-zero-credit",
        kind: SourceKind::Physical,
        width: SampleWidth::U8,
        h_mbit: 0,
        stuck: false,
        state: 0x1234_5678,
    })
    .unwrap();
    let mut drbg = Xdrbg256::new_unseeded();
    let err = instantiate_xdrbg256_from_sources(
        &mut drbg,
        &mut [&mut healthy_zero],
        QuorumPolicy::default(),
        b"s4-zero-credit-check",
    )
    .unwrap_err();
    assert!(matches!(
        err,
        HealthError::InsufficientEntropy {
            collected_mbit: 0,
            ..
        }
    ));

    // Finding S4-F5 & V2 characterization:
    // 1. Additive pooling at the accumulator layer credits `64 * 7,500 = 480,000 mbit` to a
    //    non-physical `U8` source in round 0 and pulls only ONE 64-byte batch (`8 * 500 = 4,000 mbit`)
    //    from a `500 mbit/u64` physical `U64` source (`484,000 mbit` total >= `384,000 mbit`).
    // 2. High-level `ClathrateRbg256::new_lazy(ClathrateRbgConfig::strict_hybrid())` hardcodes
    //    `OsEntropySource::new()` (`7,500 mbit/B`), and `add_seed_source` only appends custom
    //    sources without replacing or zeroing out the built-in OS credit.
    // 3. Even at the low-level `instantiate_xdrbg256_from_sources` layer, passing a `0`-credit
    //    non-physical source only enforces nominal millibit accounting (`96` batches = `384,000`
    //    credited mbit); it does NOT substantiate 384 actual bits of conditional min-entropy
    //    unless the physical source itself is independently qualified at its configured rate.
    let mut mock_os_credited = MonitoredSource::with_standard_health(CustomAuxSource {
        id: "mock-os-7500",
        kind: SourceKind::NonPhysical,
        width: SampleWidth::U8,
        h_mbit: 7_500,
        stuck: false,
        state: 0xAAA1,
    })
    .unwrap();
    let mut mock_phys_u64 = MonitoredSource::with_standard_health(CustomAuxSource {
        id: "mock-phys-u64-500",
        kind: SourceKind::Physical,
        width: SampleWidth::U64,
        h_mbit: 500,
        stuck: false,
        state: 0xBBB2,
    })
    .unwrap();
    let mut drbg_pooled = Xdrbg256::new_unseeded();
    let pooled_total = instantiate_xdrbg256_from_sources(
        &mut drbg_pooled,
        &mut [&mut mock_os_credited, &mut mock_phys_u64],
        strict_cfg.quorum,
        b"s4-f5-additive-pooling",
    )
    .unwrap();
    // 64 B * 7,500 mbit + 8 u64 * 500 mbit = 480,000 + 4,000 = 484,000 mbit (1 round only!)
    assert_eq!(pooled_total, 484_000);

    // Appending a 0-credit OS source alongside a credited OS source still terminates in 1 round
    // (`484,000 mbit`), demonstrating why `ClathrateRbg256::add_seed_source` cannot remediate S4-F5.
    let mut appended_zero_os = MonitoredSource::with_standard_health(CustomAuxSource {
        id: "appended-os-zero",
        kind: SourceKind::NonPhysical,
        width: SampleWidth::U8,
        h_mbit: 0,
        stuck: false,
        state: 0xDDD4,
    })
    .unwrap();
    let mut drbg_still_pooled = Xdrbg256::new_unseeded();
    let still_pooled_total = instantiate_xdrbg256_from_sources(
        &mut drbg_still_pooled,
        &mut [
            &mut mock_os_credited,
            &mut mock_phys_u64,
            &mut appended_zero_os,
        ],
        strict_cfg.quorum,
        b"s4-v2-appended-zero-does-not-replace",
    )
    .unwrap();
    assert_eq!(still_pooled_total, 484_000);

    // Low-level nominal accounting check when the sole non-physical source has 0 credit:
    let mut mock_os_zero_credit = MonitoredSource::with_standard_health(CustomAuxSource {
        id: "mock-os-zero",
        kind: SourceKind::NonPhysical,
        width: SampleWidth::U8,
        h_mbit: 0,
        stuck: false,
        state: 0xCCC3,
    })
    .unwrap();
    let mut drbg_phys_nominal = Xdrbg256::new_unseeded();
    let phys_nominal_total = instantiate_xdrbg256_from_sources(
        &mut drbg_phys_nominal,
        &mut [&mut mock_os_zero_credit, &mut mock_phys_u64],
        strict_cfg.quorum,
        b"s4-f5-zero-credit-os-nominal",
    )
    .unwrap();
    // 96 batches * (8 u64 * 500 = 4,000 nominal mbit) = 384,000 nominal mbit
    assert_eq!(phys_nominal_total, 384_000);
}

struct TransientHwTrngSource {
    words_before_underflow: usize,
    words_emitted: usize,
    state: u64,
}

impl EntropySource for TransientHwTrngSource {
    fn id(&self) -> &'static str {
        "sim-rndrrs-underflow"
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Physical
    }

    fn alphabet(&self) -> SampleAlphabet {
        SampleAlphabet::NonBinary
    }

    fn sample_width(&self) -> SampleWidth {
        SampleWidth::U64
    }

    fn min_entropy_mbit_per_sample(&self) -> u32 {
        4_000
    }

    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
        let aligned = (dest.len() / 8) * 8;
        if aligned == 0 {
            return Err(SourceReadError);
        }
        for chunk in dest[..aligned].chunks_exact_mut(8) {
            if self.words_emitted >= self.words_before_underflow {
                dest.fill(0);
                return Err(SourceReadError);
            }
            self.words_emitted += 1;
            self.state = self
                .state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            chunk.copy_from_slice(&self.state.to_le_bytes());
        }
        Ok(aligned)
    }
}

#[test]
fn transient_hw_rng_underflow_zeroizes_and_preserves_quorum() {
    // Reproduces the ARMv8.5 `FEAT_RNG` (`RNDRRS`) transient underflow observed on Azure
    // `ubuntu-24.04-arm` (`#33`): a single 8-byte probe succeeds, then burst multi-word pulls
    // (`16 B` or `128 B` startup batches) exhaust the non-blocking retry loop.
    let mut raw_hw = TransientHwTrngSource {
        words_before_underflow: 1,
        words_emitted: 0,
        state: 0x517C_C1B7_2722_0A95,
    };
    let mut probe = [0u8; 8];
    assert_eq!(raw_hw.pull_raw_bytes(&mut probe), Ok(8));

    let mut dirty = [0xAAu8; 16];
    assert_eq!(raw_hw.pull_raw_bytes(&mut dirty), Err(SourceReadError));
    assert_eq!(
        dirty, [0u8; 16],
        "underflowing pull must zeroize caller buffer"
    );

    let mut mon_hw = MonitoredSource::with_standard_health(TransientHwTrngSource {
        words_before_underflow: 3,
        words_emitted: 0,
        state: 0x9E37_79B9_7F4A_7C15,
    })
    .unwrap();
    assert_eq!(
        mon_hw.ensure_healthy(),
        Err(HealthError::SourceReadFailed {
            source_id: "sim-rndrrs-underflow",
        })
    );
    assert!(
        !matches!(mon_hw.state(), HealthState::Quarantined(_)),
        "read underflow must not permanently quarantine a transient hardware source"
    );

    // Default quorum succeeds cleanly via healthy non-physical OS source even when the
    // optional hardware TRNG underflows during startup/collection.
    let mut mock_os = MonitoredSource::with_standard_health(CustomAuxSource {
        id: "mock-os",
        kind: SourceKind::NonPhysical,
        width: SampleWidth::U8,
        h_mbit: 7_500,
        stuck: false,
        state: 0x1111_2222,
    })
    .unwrap();
    let mut drbg_default = Xdrbg256::new_unseeded();
    let credited = instantiate_xdrbg256_from_sources(
        &mut drbg_default,
        &mut [&mut mock_os, &mut mon_hw],
        QuorumPolicy::default(),
        b"33-default-tolerates-rndrrs-underflow",
    )
    .unwrap();
    assert_eq!(credited, 480_000);

    // Under `strict_hybrid` (`min_healthy_sources: 2, require_physical_source: true`), an
    // underflowing hardware TRNG neither increments `healthy_contributors` (`QuorumNotMet` with
    // 1 non-physical source) nor satisfies `require_physical_source` (`PhysicalSourceRequired`
    // with 2 non-physical sources), whereas a second healthy physical source preserves instantiation.
    let mut drbg_strict_quorum = Xdrbg256::new_unseeded();
    let err_quorum = instantiate_xdrbg256_from_sources(
        &mut drbg_strict_quorum,
        &mut [&mut mock_os, &mut mon_hw],
        ClathrateRbgConfig::strict_hybrid().quorum,
        b"33-strict-rejects-underflowing-2nd-source",
    )
    .unwrap_err();
    assert_eq!(
        err_quorum,
        HealthError::QuorumNotMet {
            healthy_contributors: 1,
            min_required: 2,
        }
    );

    let mut mock_aux_nonphys = MonitoredSource::with_standard_health(CustomAuxSource {
        id: "mock-aux-nonphys",
        kind: SourceKind::NonPhysical,
        width: SampleWidth::U8,
        h_mbit: 0,
        stuck: false,
        state: 0x2222_3333,
    })
    .unwrap();
    let mut drbg_strict_no_phys = Xdrbg256::new_unseeded();
    let err_no_phys = instantiate_xdrbg256_from_sources(
        &mut drbg_strict_no_phys,
        &mut [&mut mock_os, &mut mock_aux_nonphys, &mut mon_hw],
        ClathrateRbgConfig::strict_hybrid().quorum,
        b"33-strict-rejects-sole-underflowing-phys",
    )
    .unwrap_err();
    assert_eq!(err_no_phys, HealthError::PhysicalSourceRequired);

    let mut mock_jitter = MonitoredSource::with_standard_health(CustomAuxSource {
        id: "mock-jitter",
        kind: SourceKind::Physical,
        width: SampleWidth::U64,
        h_mbit: 500,
        stuck: false,
        state: 0x3333_4444,
    })
    .unwrap();
    let mut drbg_strict_ok = Xdrbg256::new_unseeded();
    let strict_credited = instantiate_xdrbg256_from_sources(
        &mut drbg_strict_ok,
        &mut [&mut mock_os, &mut mock_jitter, &mut mon_hw],
        ClathrateRbgConfig::strict_hybrid().quorum,
        b"33-strict-succeeds-with-healthy-phys",
    )
    .unwrap();
    assert_eq!(strict_credited, 484_000);
}

const fn mod25_step(idx: u64) -> u64 {
    let j = idx % 25;
    1 + ((7 * j) % 3) + if j % 5 == 4 { 1 } else { 0 }
}

/// Exact replica of `clathrate_sys::platform::probe_timer_granularity` (`platform.rs:33-61`),
/// cross-checked by the direct production unit test in `clathrate-sys/src/sources.rs`.
fn eval_probe_timer_granularity(mut sample_fn: impl FnMut() -> Option<u64>) -> (bool, usize) {
    let mut distinct_deltas = 0usize;
    let mut prev = match sample_fn() {
        Some(v) => v,
        None => return (false, 0),
    };
    let mut last_delta = 0u64;
    for i in 0..32u64 {
        let mut acc = prev ^ i;
        let steps = 64 + (i * 48);
        for step in 0..steps {
            acc = std::hint::black_box(acc.rotate_left(7).wrapping_add(step));
        }
        std::hint::black_box(acc);
        let Some(now) = sample_fn() else {
            return (false, distinct_deltas);
        };
        let delta = now.wrapping_sub(prev);
        if delta > 0 && delta != last_delta {
            distinct_deltas += 1;
            last_delta = delta;
        }
        prev = now;
    }
    (distinct_deltas >= 4, distinct_deltas)
}

#[test]
fn algebraic_folding_cancellation_and_deterministic_clock_blindspots() {
    // 1. Finding S4-F2a: Constant-delta 64-subround parity collapse.
    for c in 0u64..=255 {
        let folded = fold_64_subrounds(&[c; 64]);
        let expected = if c.count_ones() % 2 == 0 {
            0u64
        } else {
            u64::MAX
        };
        assert_eq!(folded, expected, "unexpected constant-delta fold at c={c}");
    }

    // 2. Finding S4-F2b: Adjacent `{1, 2}`-tick subround bit cancellation.
    // `subround i - 1` rotates `1` by `64 - i`; `subround i` rotates `2 = 1 << 1` by `63 - i`.
    for i in 1usize..64 {
        let mut pair_12 = [0u64; 64];
        pair_12[i - 1] = 1;
        pair_12[i] = 2;
        assert_eq!(
            fold_64_subrounds(&pair_12),
            0u64,
            "adjacent (1, 2) subround deltas at ({}, {i}) annihilate completely to 0",
            i - 1
        );
    }

    // 3a. Finding S4-F3 / V3 Distinction A — Pure call-indexed `{0, 1}` rational clock `floor(33*k/100)`:
    //     - Rejected by `probe_timer_granularity` (`distinct_deltas == 1 < 4`, because `delta == 0`
    //       is skipped and every positive step equals `1`).
    //     - Accepted by `Sp90bHealthMonitor` alone (`25` periodic `u64` words, `0` alarms).
    {
        let (passed_probe, dd) = {
            let mut k_probe = 0u64;
            eval_probe_timer_granularity(|| {
                let v = (k_probe * 33) / 100;
                k_probe += 1;
                Some(v)
            })
        };
        assert!(!passed_probe && dd == 1);

        let mut k = 0u64;
        let mut rat_clock = || -> Option<u64> {
            let v = (k * 33) / 100;
            k += 1;
            Some(v)
        };
        let cfg = HealthConfig::standard(SampleAlphabet::NonBinary, SampleWidth::U64, 500).unwrap();
        let mut mon = Sp90bHealthMonitor::new(cfg);
        let mut distinct = BTreeSet::new();
        for _ in 0..2_000 {
            let mut deltas = [0u64; 64];
            for slot in &mut deltas {
                let t0 = rat_clock().unwrap();
                let t1 = rat_clock().unwrap();
                *slot = t1.wrapping_sub(t0);
            }
            let w = fold_64_subrounds(&deltas);
            distinct.insert(w);
            assert!(mon.observe_sample(w, "det-rat33").is_ok());
        }
        assert_eq!(mon.state(), HealthState::Healthy);
        assert_eq!(distinct.len(), 25);
    }

    // 3b. Finding S4-F3 / V3 Distinction B — Single identical period-25 modulated deterministic clock:
    //     One stateful deterministic clock (`H_infty = 0`) passes BOTH `probe_timer_granularity`
    //     (`distinct_deltas == 28 >= 4`) AND continues directly into 64-subround harvesting +
    //     `Sp90bHealthMonitor` (`25` periodic `u64` words, `max_apt512 = 21 << 410`, `0` alarms).
    let mut call_idx = 0u64;
    let mut ticks = 0u64;
    let mut mod25_clock = || -> Option<u64> {
        let out = ticks;
        ticks = ticks.wrapping_add(mod25_step(call_idx));
        call_idx = call_idx.wrapping_add(1);
        Some(out)
    };

    let (passed_probe, dd) = eval_probe_timer_granularity(&mut mod25_clock);
    assert!(
        passed_probe && dd == 28,
        "expected (true, 28), got ({passed_probe}, {dd})"
    );

    let cfg = HealthConfig::standard(SampleAlphabet::NonBinary, SampleWidth::U64, 500).unwrap();
    assert_eq!(cfg.rct_intermittent_cutoff, 41);
    assert_eq!(cfg.apt_intermittent_cutoff, 410);
    let mut mon = Sp90bHealthMonitor::new(cfg);

    let mut distinct_words = BTreeSet::new();
    let mut words = Vec::with_capacity(10_000);
    for _ in 0..10_000 {
        let mut deltas = [0u64; 64];
        for slot in &mut deltas {
            let t0 = mod25_clock().unwrap();
            let t1 = mod25_clock().unwrap();
            *slot = t1.wrapping_sub(t0);
        }
        let w = fold_64_subrounds(&deltas);
        distinct_words.insert(w);
        words.push(w);
        assert!(
            mon.observe_sample(w, "det-mod25").is_ok(),
            "online RCT/APT at 500 mbit cannot detect a 25-state deterministic clock"
        );
    }
    assert_eq!(mon.state(), HealthState::Healthy);
    assert_eq!(distinct_words.len(), 25);
    for idx in 25..words.len() {
        assert_eq!(
            words[idx],
            words[idx - 25],
            "strictly periodic with period 25"
        );
    }
}

struct U64SeriesStats {
    distinct_u64: usize,
    max_u64_count: usize,
    h_mcv_u64: f64,
    count_zero: usize,
    count_u64_max: usize,
    max_rct_run: usize,
    max_apt512: usize,
    mon_intermittent: usize,
    mon_permanent: usize,
    u64_collisions: usize,
    u64_col_mean_step: f64,
    top5: Vec<(u64, usize)>,
}

fn summarize_u64_series(words: &[u64]) -> U64SeriesStats {
    let n = words.len();
    let mut freq: HashMap<u64, usize> = HashMap::with_capacity(n.min(262_144));
    let mut max_rct_run = 1usize;
    let mut cur_run = 1usize;
    let mut max_apt512 = 1usize;

    for (i, &w) in words.iter().enumerate() {
        *freq.entry(w).or_insert(0) += 1;
        if i > 0 {
            if w == words[i - 1] {
                cur_run += 1;
                max_rct_run = max_rct_run.max(cur_run);
            } else {
                cur_run = 1;
            }
        }
    }
    for win in words.chunks(512) {
        if let Some(&anchor) = win.first() {
            let m = win.iter().filter(|&&x| x == anchor).count();
            max_apt512 = max_apt512.max(m);
        }
    }

    let cfg = HealthConfig::standard(SampleAlphabet::NonBinary, SampleWidth::U64, 500).unwrap();
    let mut mon = Sp90bHealthMonitor::new(cfg);
    let mut mon_intermittent = 0usize;
    let mut mon_permanent = 0usize;
    for &w in words {
        if mon.observe_sample(w, "cpu-exec-jitter").is_err() {
            if matches!(mon.state(), HealthState::Quarantined(_)) {
                mon_permanent += 1;
                break;
            } else {
                mon_intermittent += 1;
            }
        }
    }

    let distinct_u64 = freq.len();
    let count_zero = freq.get(&0u64).copied().unwrap_or(0);
    let count_u64_max = freq.get(&u64::MAX).copied().unwrap_or(0);
    let mut top: Vec<(u64, usize)> = freq.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let max_u64_count = top[0].1;
    let p_hat = (max_u64_count as f64) / (n as f64);
    let z = 2.575_829_303_548_901_f64;
    let p_u = (p_hat + z * ((p_hat * (1.0 - p_hat)) / (n as f64)).sqrt()).min(1.0);
    let h_mcv_u64 = -p_u.log2();

    let mut seen_epoch: HashMap<u64, ()> = HashMap::new();
    let mut col_steps = Vec::new();
    let mut step = 0usize;
    for &w in words {
        step += 1;
        if seen_epoch.insert(w, ()).is_some() {
            col_steps.push(step);
            seen_epoch.clear();
            step = 0;
        }
    }
    let u64_collisions = col_steps.len();
    let u64_col_mean_step = if u64_collisions > 0 {
        (col_steps.iter().sum::<usize>() as f64) / (u64_collisions as f64)
    } else {
        0.0
    };
    top.truncate(5);

    U64SeriesStats {
        distinct_u64,
        max_u64_count,
        h_mcv_u64,
        count_zero,
        count_u64_max,
        max_rct_run,
        max_apt512,
        mon_intermittent,
        mon_permanent,
        u64_collisions,
        u64_col_mean_step,
        top5: top,
    }
}

fn format_u64_stats_json(label: &str, capture_ms: f64, st: &U64SeriesStats) -> String {
    let top5_items: Vec<String> = st
        .top5
        .iter()
        .map(|(w, c)| format!("\"0x{w:016x}:{c}\""))
        .collect();
    format!(
        "{{\"label\": \"{label}\", \"capture_ms\": {capture_ms:.2}, \"distinct_u64\": {}, \"max_u64_count\": {}, \"h_mcv_u64\": {:.6}, \"count_zero\": {}, \"count_u64_max\": {}, \"max_rct_run\": {}, \"max_apt512\": {}, \"mon_intermittent\": {}, \"mon_permanent\": {}, \"u64_collisions\": {}, \"u64_col_mean_step\": {:.2}, \"top5\": [{}]}}",
        st.distinct_u64,
        st.max_u64_count,
        st.h_mcv_u64,
        st.count_zero,
        st.count_u64_max,
        st.max_rct_run,
        st.max_apt512,
        st.mon_intermittent,
        st.mon_permanent,
        st.u64_collisions,
        st.u64_col_mean_step,
        top5_items.join(", ")
    )
}

#[inline(never)]
fn harvest_harness_subrounds_via_os_timer(
    mem: &mut [u64; 512],
    cursor: &mut usize,
    out_deltas: &mut [u64; 64],
) {
    let mut cur = *cursor;
    for slot_d in out_deltas.iter_mut() {
        let t0 = OsPlatform::sample_high_res_timer().expect("high_res_timer");
        let mut acc = mem[cur & 511];
        for _ in 0..24 {
            cur = (cur.wrapping_add(9)) & 511;
            let slot = &mut mem[cur];
            acc = std::hint::black_box(acc.rotate_left(13).wrapping_add(*slot ^ 1));
            *slot = std::hint::black_box(acc);
        }
        let t1 = OsPlatform::sample_high_res_timer().expect("high_res_timer");
        *slot_d = t1.wrapping_sub(t0);
    }
    *cursor = cur;
}

fn capture_flag(name: &str) -> bool {
    match env::var(name).as_deref() {
        Err(env::VarError::NotPresent) | Ok("0") => false,
        Ok("1") => true,
        _ => panic!("{name} must be 0 or 1"),
    }
}

fn pull_exact(src: &mut CpuJitterSource, buf: &mut [u8]) {
    assert_eq!(
        src.pull_raw_bytes(buf).expect("jitter capture failed"),
        buf.len(),
        "short jitter capture"
    );
}

#[test]
fn invalid_capture_options_fail_before_sampling() {
    for (name, value) in [
        ("CLATHRATE_S4_EXTRA_RUNS", "invalid"),
        ("CLATHRATE_S4_SKIP_EXEC_RESTART", "true"),
        ("CLATHRATE_S4_EXPORT_CONTROLS_AND_TIMER", "2"),
    ] {
        let result = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "reproducible_s4_raw_noise_and_restart_capture_exporter",
            ])
            .env_remove("CLATHRATE_S4_CHILD_HARVEST")
            .env("CLATHRATE_S4_RAW_CAPTURE_DIR", env::current_exe().unwrap())
            .env("CLATHRATE_S4_EXTRA_RUNS", "0")
            .env("CLATHRATE_S4_SKIP_EXEC_RESTART", "0")
            .env("CLATHRATE_S4_EXPORT_CONTROLS_AND_TIMER", "0")
            .env(name, value)
            .output()
            .expect("run exporter with invalid configuration");
        assert!(!result.status.success());
        let diagnostic = format!("{name} must be");
        assert!(
            [result.stdout, result.stderr]
                .iter()
                .any(|output| String::from_utf8_lossy(output).contains(&diagnostic)),
            "missing diagnostic for {name}"
        );
    }
}

#[test]
fn reproducible_s4_raw_noise_and_restart_capture_exporter() {
    // Child helper mode for OS process-spawn restart matrix collection
    if capture_flag("CLATHRATE_S4_CHILD_HARVEST") {
        let mut src = CpuJitterSource::new();
        let mut raw = vec![0u8; 2_024 * 8];
        pull_exact(&mut src, &mut raw);
        let path = env::var_os("CLATHRATE_S4_CHILD_OUT").expect("CLATHRATE_S4_CHILD_OUT");
        File::create_new(path)
            .and_then(|mut f| f.write_all(&raw))
            .expect("write child raw capture");
        return;
    }

    // Self-test pure-Rust FIPS 180-4 SHA-256 against official NIST FIPS 180-4 vectors
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // Always verify projection math deterministically
    assert_eq!(xor_fold_u64_to_u8(0x5555_5555_5555_5555), 0x00);
    assert_eq!(xor_fold_u64_to_u8(0xAAAA_AAAA_AAAA_AAAA), 0x00);
    assert_eq!(xor_fold_u64_to_u8(0x0102_0408_1020_4080), 0xFF);

    let Some(out_dir_str) = env::var_os("CLATHRATE_S4_RAW_CAPTURE_DIR") else {
        return;
    };
    assert!(
        !out_dir_str.is_empty(),
        "empty CLATHRATE_S4_RAW_CAPTURE_DIR"
    );
    let extra_runs = match env::var("CLATHRATE_S4_EXTRA_RUNS") {
        Err(env::VarError::NotPresent) => 0,
        Ok(s) => s
            .parse::<usize>()
            .expect("CLATHRATE_S4_EXTRA_RUNS must be a nonnegative integer"),
        Err(e) => panic!("invalid CLATHRATE_S4_EXTRA_RUNS: {e}"),
    };
    let skip_exec = capture_flag("CLATHRATE_S4_SKIP_EXEC_RESTART");
    let controls = capture_flag("CLATHRATE_S4_EXPORT_CONTROLS_AND_TIMER");

    assert!(
        CpuJitterSource::is_available(),
        "CpuJitterSource must be available to capture raw timing noise"
    );

    let out_dir = PathBuf::from(&out_dir_str);
    fs::create_dir_all(&out_dir).expect("create CLATHRATE_S4_RAW_CAPTURE_DIR");
    assert!(
        fs::read_dir(&out_dir)
            .expect("inspect capture directory")
            .next()
            .is_none(),
        "capture directory must be empty"
    );
    let mut sha256_manifest: BTreeMap<String, String> = BTreeMap::new();
    let mut run_json_entries: Vec<String> = Vec::new();

    // 1. Primary 1,000,000-u64 raw unconditioned capture (`t0`)
    let n_words = 1_000_000usize;
    let mut src = CpuJitterSource::new();
    let mut raw_bytes = vec![0u8; n_words * 8];
    let t0 = Instant::now();
    pull_exact(&mut src, &mut raw_bytes);
    let capture_ms = t0.elapsed().as_secs_f64() * 1e3;

    let words: Vec<u64> = raw_bytes
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let primary_stats = summarize_u64_series(&words);
    run_json_entries.push(format_u64_stats_json("t0", capture_ms, &primary_stats));

    let le_stream_1m = &raw_bytes[..1_000_000];
    let lsb0_1m: Vec<u8> = words.iter().map(|&w| (w & 0xFF) as u8).collect();
    let msb7_1m: Vec<u8> = words.iter().map(|&w| (w >> 56) as u8).collect();
    let xor8_1m: Vec<u8> = words.iter().map(|&w| xor_fold_u64_to_u8(w)).collect();

    write_tracked_bin(
        &out_dir,
        &mut sha256_manifest,
        "jitter_le_stream_1M.bin",
        le_stream_1m,
    );
    write_tracked_bin(
        &out_dir,
        &mut sha256_manifest,
        "jitter_u64_lsb0_1M.bin",
        &lsb0_1m,
    );
    write_tracked_bin(
        &out_dir,
        &mut sha256_manifest,
        "jitter_u64_msb7_1M.bin",
        &msb7_1m,
    );
    write_tracked_bin(
        &out_dir,
        &mut sha256_manifest,
        "jitter_u64_xor8_1M.bin",
        &xor8_1m,
    );

    // Optional sequential within-session repeat runs (`CLATHRATE_S4_EXTRA_RUNS`, e.g. `4` for `t1..t4`)
    for r in 1..=extra_runs {
        let mut r_src = CpuJitterSource::new();
        let mut r_raw = vec![0u8; n_words * 8];
        let rt0 = Instant::now();
        pull_exact(&mut r_src, &mut r_raw);
        let rms = rt0.elapsed().as_secs_f64() * 1e3;
        let r_words: Vec<u64> = r_raw
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let r_stats = summarize_u64_series(&r_words);
        run_json_entries.push(format_u64_stats_json(&format!("t{r}"), rms, &r_stats));

        let r_lsb0: Vec<u8> = r_words.iter().map(|&w| (w & 0xFF) as u8).collect();
        let r_xor8: Vec<u8> = r_words.iter().map(|&w| xor_fold_u64_to_u8(w)).collect();
        write_tracked_bin(
            &out_dir,
            &mut sha256_manifest,
            &format!("jitter_seq_t{r}_u64_lsb0_1M.bin"),
            &r_lsb0,
        );
        write_tracked_bin(
            &out_dir,
            &mut sha256_manifest,
            &format!("jitter_seq_t{r}_u64_xor8_1M.bin"),
            &r_xor8,
        );
    }

    // 2. Collect 1,000 x 1,000 in-process restart matrices (`xor8` & `lsb0`)
    let mut inproc_xor8 = Vec::with_capacity(1_000_000);
    let mut inproc_lsb0 = Vec::with_capacity(1_000_000);
    let mut inproc_col0_u64 = BTreeSet::new();
    let mut restart_buf = vec![0u8; 1_000 * 8];
    for _ in 0..1_000 {
        let mut r_src = CpuJitterSource::new();
        pull_exact(&mut r_src, &mut restart_buf);
        for (idx, c) in restart_buf.chunks_exact(8).enumerate() {
            let w = u64::from_le_bytes(c.try_into().unwrap());
            if idx == 0 {
                inproc_col0_u64.insert(w);
            }
            inproc_xor8.push(xor_fold_u64_to_u8(w));
            inproc_lsb0.push((w & 0xFF) as u8);
        }
    }
    write_tracked_bin(
        &out_dir,
        &mut sha256_manifest,
        "jitter_inproc_cold_xor8_1M.bin",
        &inproc_xor8,
    );
    write_tracked_bin(
        &out_dir,
        &mut sha256_manifest,
        "jitter_inproc_cold_lsb0_1M.bin",
        &inproc_lsb0,
    );

    // 3. Optional 1,000 x 1,000 OS process-spawn restart matrices (`xor8` & `lsb0`, cold + post-1024)
    let mut exec_recorded = false;
    let mut exec_col0_distinct = 0usize;
    let mut exec_col1024_distinct = 0usize;
    if !skip_exec {
        let exe = env::current_exe().expect("current_exe");
        let child_tmp = out_dir.join(".child_harvest.tmp");
        let mut exec_cold_xor8 = Vec::with_capacity(1_000_000);
        let mut exec_cold_lsb0 = Vec::with_capacity(1_000_000);
        let mut exec_post_xor8 = Vec::with_capacity(1_000_000);
        let mut exec_post_lsb0 = Vec::with_capacity(1_000_000);
        let mut col0_set = BTreeSet::new();
        let mut col1024_set = BTreeSet::new();
        for r in 0..1_000usize {
            let status = Command::new(&exe)
                .args([
                    "--exact",
                    "reproducible_s4_raw_noise_and_restart_capture_exporter",
                    "--nocapture",
                ])
                .env("CLATHRATE_S4_CHILD_HARVEST", "1")
                .env("CLATHRATE_S4_CHILD_OUT", &child_tmp)
                .env_remove("CLATHRATE_S4_RAW_CAPTURE_DIR")
                .stdout(std::process::Stdio::null())
                .status()
                .expect("spawn child test binary");
            assert!(status.success(), "child harvest failed at restart {r}");
            let child_bytes = fs::read(&child_tmp).expect("read child bytes");
            fs::remove_file(&child_tmp).expect("remove child capture before next restart");
            assert_eq!(child_bytes.len(), 2_024 * 8);
            let c_words: Vec<u64> = child_bytes
                .chunks_exact(8)
                .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                .collect();
            col0_set.insert(c_words[0]);
            col1024_set.insert(c_words[1_024]);
            for &w in &c_words[..1_000] {
                exec_cold_xor8.push(xor_fold_u64_to_u8(w));
                exec_cold_lsb0.push((w & 0xFF) as u8);
            }
            for &w in &c_words[1_024..2_024] {
                exec_post_xor8.push(xor_fold_u64_to_u8(w));
                exec_post_lsb0.push((w & 0xFF) as u8);
            }
        }
        exec_col0_distinct = col0_set.len();
        exec_col1024_distinct = col1024_set.len();
        write_tracked_bin(
            &out_dir,
            &mut sha256_manifest,
            "jitter_exec_cold_xor8_1M.bin",
            &exec_cold_xor8,
        );
        write_tracked_bin(
            &out_dir,
            &mut sha256_manifest,
            "jitter_exec_cold_lsb0_1M.bin",
            &exec_cold_lsb0,
        );
        write_tracked_bin(
            &out_dir,
            &mut sha256_manifest,
            "jitter_exec_post1024_xor8_1M.bin",
            &exec_post_xor8,
        );
        write_tracked_bin(
            &out_dir,
            &mut sha256_manifest,
            "jitter_exec_post1024_lsb0_1M.bin",
            &exec_post_lsb0,
        );
        exec_recorded = true;
    }

    // 4. Optional timer diagnostics & deterministic negative controls (`CLATHRATE_S4_EXPORT_CONTROLS_AND_TIMER=1`)
    let mut timer_diag_json = String::from("null");
    if controls {
        // 4a. 1,000,000 back-to-back `OsPlatform::sample_high_res_timer()` reads
        let mut b2b_u8 = Vec::with_capacity(1_000_000);
        let mut b2b_zero = 0usize;
        let mut prev = OsPlatform::sample_high_res_timer().expect("high_res_timer");
        for _ in 0..1_000_000 {
            let now = OsPlatform::sample_high_res_timer().expect("high_res_timer");
            let d = now.wrapping_sub(prev);
            if d == 0 {
                b2b_zero += 1;
            }
            b2b_u8.push(d.min(255) as u8);
            prev = now;
        }
        write_tracked_bin(
            &out_dir,
            &mut sha256_manifest,
            "timer_b2b_delta_u8_1M.bin",
            &b2b_u8,
        );

        // 4b. 1,000,000 24-hop harness subround deltas via `OsPlatform::sample_high_res_timer()`
        let samples = 15_626usize;
        let mut mem = Box::new([0x9E37_79B9_7F4A_7C15u64; 512]);
        let mut cursor = 0usize;
        let mut sub_buf = [0u64; 64];
        let mut sub_deltas = Vec::with_capacity(samples * 64);
        let sub_t0 = Instant::now();
        for _ in 0..samples {
            harvest_harness_subrounds_via_os_timer(&mut mem, &mut cursor, &mut sub_buf);
            sub_deltas.extend_from_slice(&sub_buf);
        }
        let sub_ms = sub_t0.elapsed().as_secs_f64() * 1e3;
        sub_deltas.truncate(1_000_000);

        let mut d_hist: BTreeMap<u64, usize> = BTreeMap::new();
        let mut ge_256 = 0usize;
        for &d in &sub_deltas {
            *d_hist.entry(d).or_insert(0) += 1;
            if d >= 256 {
                ge_256 += 1;
            }
        }
        let sub_u8: Vec<u8> = sub_deltas.iter().map(|&d| d.min(255) as u8).collect();
        let sub_lsb1: Vec<u8> = sub_deltas.iter().map(|&d| (d & 1) as u8).collect();
        write_tracked_bin(
            &out_dir,
            &mut sha256_manifest,
            "harness_subround_delta_u8_1M.bin",
            &sub_u8,
        );
        write_tracked_bin(
            &out_dir,
            &mut sha256_manifest,
            "harness_subround_lsb_1b_1M.bin",
            &sub_lsb1,
        );

        // 4c. Single period-25 modulated deterministic clock (`control_mod25_*`: passes BOTH
        //     `probe_timer_granularity` and `Sp90bHealthMonitor`, `H_infty = 0`)
        let mut c_idx = 0u64;
        let mut c_ticks = 0u64;
        let mut mod25 = || -> Option<u64> {
            let out = c_ticks;
            c_ticks = c_ticks.wrapping_add(mod25_step(c_idx));
            c_idx = c_idx.wrapping_add(1);
            Some(out)
        };
        let (probe_ok, probe_dd) = eval_probe_timer_granularity(&mut mod25);
        assert!(probe_ok && probe_dd == 28);

        let mut mod_words = Vec::with_capacity(1_000_000);
        for _ in 0..1_000_000 {
            let mut deltas = [0u64; 64];
            for slot in &mut deltas {
                let a = mod25().unwrap();
                let b = mod25().unwrap();
                *slot = b.wrapping_sub(a);
            }
            mod_words.push(fold_64_subrounds(&deltas));
        }
        let mod_stats = summarize_u64_series(&mod_words);
        assert_eq!(mod_stats.distinct_u64, 25);
        assert_eq!(mod_stats.mon_intermittent, 0);
        assert_eq!(mod_stats.mon_permanent, 0);

        let mut mod_le = Vec::with_capacity(1_000_000);
        for &w in &mod_words[..125_000] {
            mod_le.extend_from_slice(&w.to_le_bytes());
        }
        let mod_lsb0: Vec<u8> = mod_words.iter().map(|&w| (w & 0xFF) as u8).collect();
        let mod_xor8: Vec<u8> = mod_words.iter().map(|&w| xor_fold_u64_to_u8(w)).collect();
        write_tracked_bin(
            &out_dir,
            &mut sha256_manifest,
            "control_mod25_le_stream_1M.bin",
            &mod_le,
        );
        write_tracked_bin(
            &out_dir,
            &mut sha256_manifest,
            "control_mod25_u64_lsb0_1M.bin",
            &mod_lsb0,
        );
        write_tracked_bin(
            &out_dir,
            &mut sha256_manifest,
            "control_mod25_u64_xor8_1M.bin",
            &mod_xor8,
        );

        let mut mod_restart_xor8 = Vec::with_capacity(1_000_000);
        for r in 0..1_000u64 {
            let mut r_idx = r % 25;
            let mut r_ticks = 0u64;
            for _ in 0..1_000 {
                let mut deltas = [0u64; 64];
                for slot in &mut deltas {
                    let a = r_ticks;
                    r_ticks = r_ticks.wrapping_add(mod25_step(r_idx));
                    r_idx += 1;
                    let b = r_ticks;
                    r_ticks = r_ticks.wrapping_add(mod25_step(r_idx));
                    r_idx += 1;
                    *slot = b.wrapping_sub(a);
                }
                mod_restart_xor8.push(xor_fold_u64_to_u8(fold_64_subrounds(&deltas)));
            }
        }
        write_tracked_bin(
            &out_dir,
            &mut sha256_manifest,
            "control_mod25_restart_xor8_1M.bin",
            &mod_restart_xor8,
        );

        let low12: Vec<String> = d_hist
            .iter()
            .take(12)
            .map(|(d, c)| format!("\"{d}:{c}\""))
            .collect();
        timer_diag_json = format!(
            "{{\"b2b_zero_deltas\": {b2b_zero}, \"subround_capture_ms\": {sub_ms:.2}, \"subround_distinct_deltas\": {}, \"subround_ge_256\": {ge_256}, \"subround_low12_hist\": [{}], \"control_mod25\": {}}}",
            d_hist.len(),
            low12.join(", "),
            format_u64_stats_json("control_mod25", 0.0, &mod_stats)
        );
    }

    // Verify 100% of `.bin` files on disk in `out_dir` are recorded in `sha256_manifest`
    let disk_bins: BTreeSet<String> = fs::read_dir(&out_dir)
        .expect("read_dir out_dir")
        .map(|e| {
            e.expect("read capture entry")
                .file_name()
                .into_string()
                .expect("invalid capture filename")
        })
        .collect();
    let manifest_keys: BTreeSet<String> = sha256_manifest.keys().cloned().collect();
    assert_eq!(
        disk_bins, manifest_keys,
        "every exported .bin dataset must have a FIPS 180-4 SHA-256 entry in capture_summary.json"
    );

    let sha256_lines: Vec<String> = sha256_manifest
        .iter()
        .map(|(k, v)| format!("    \"{k}\": \"{v}\""))
        .collect();

    let mut summary = File::create_new(out_dir.join("capture_summary.json")).unwrap();
    writeln!(
        summary,
        "{{\n  \"samples_u64\": {n_words},\n  \"capture_ms\": {capture_ms:.2},\n  \"distinct_u64\": {},\n  \"max_u64_count\": {},\n  \"hw_rng_available\": {},\n  \"exec_restarts_captured\": {exec_recorded},\n  \"inproc_col0_distinct_u64\": {},\n  \"exec_col0_distinct_u64\": {exec_col0_distinct},\n  \"exec_col1024_distinct_u64\": {exec_col1024_distinct},\n  \"sequential_runs\": [\n    {}\n  ],\n  \"timer_and_controls\": {timer_diag_json},\n  \"sha256\": {{\n{}\n  }}\n}}",
        primary_stats.distinct_u64,
        primary_stats.max_u64_count,
        CpuHwRngSource::is_available(),
        inproc_col0_u64.len(),
        run_json_entries.join(",\n    "),
        sha256_lines.join(",\n")
    )
    .unwrap();
}
