// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Sprint 3 Mathematical Correctness & State-Machine Verification Suite (`clathrate-core`).
//!
//! Verification taxonomy (labeled per check):
//! 1. **Exhaustive finite-domain proofs**:
//!    - `xdrbg_encode_tag`: 100% of valid XDRBG pairs `{0, 1, 2} x {0..=84}` (`255` pairs ->
//!      bijective onto `0..=254`), suffix-terminated transcript parseability across colliding
//!      message lengths, and 100% of `u8 x (85..=65535)` (`16,755,456` pairs) + `usize` upper
//!      boundaries returning `AlphaTooLong`, plus explicit characterization of the `domain <= 2`
//!      precondition on `domain >= 3`.
//!    - Reduced-width unsigned Lemire rejection sampling: 100% of `(upper_bound, word)` pairs for
//!      `w = 8` (`254 x 256 = 65,024` pairs) and `w = 12` (`4,094 x 4,096 = 16,769,024` pairs),
//!      proving exact zero modulo bias (`count[r] == 2^w / s` for all `r`), plus exhaustive 4-item
//!      Fisher-Yates permutation bijection (`24/24` permutations) and direct boundary/rejection
//!      contracts on production `sample_uniform_u32` and `sample_uniform_u64`.
//!    - `compute_rct_cutoff`: 100% of `(alpha_exp, h_mbit)` in `(1..=64) x (1..=64_000)`
//!      (`4,096,000` pairs) verified against exact integer ceiling bounds.
//!    - `compute_apt_cutoff` (bounded selection of exponents):
//!      * Pure-Rust `#![forbid(unsafe_code)]` arbitrary-precision `BigUint` exact dyadic rational
//!        verifier across integer bit rates `H = 1..=64` (`W in {2, 3, 16, 64, 512, 1024}`,
//!        `alpha_exp in {1, 20, 50, 64}`).
//!      * Exhaustive `u128` recurrence non-overflow & unimodality check across `65,000` curves
//!        (`W = 1024, h = 1..=1_000` and `W = 512, h = 1..=64_000`).
//!      * Fail-closed external Python 160-digit (`~530`-bit) `Decimal` + `math.comb` sweep across
//!        `180,000` selected `(W, alpha_exp, h_mbit)` points. Private Q38 rounding is checked
//!        by the library unit suite (`PYTHONOPTIMIZE=2`-safe; explicit offline skip via
//!        `CLATHRATE_SKIP_EXTERNAL_PYTHON_MATH=1`).
//! 2. **Bounded state-space & boundary exploration**:
//!    - `XdrbgCore` (`Xdrbg256` & `Xdrbg512`), `HealthConfig::build`, `Sp90bHealthMonitor`,
//!      `MonitoredSource`, and `EntropyAccumulator` boundary transitions, error atomicity,
//!      destination zeroization, mid-collection fault restarts, and permanent quarantine latches.
//! 3. **Deterministic seeded property-based tests (`SplitMix64`, fixed seeds)**:
//!    - `2,000` randomized multi-step action sequences per state machine (`XdrbgCore` and
//!      `Sp90bHealthMonitor`) against reference state-machine models, and `2,000` adversarial
//!      framing transcripts verified via an explicit canonical left-inverse byte parser.

use std::collections::BTreeSet;
use std::env;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::Command;

use zeroize::Zeroize;

use clathrate_core::{
    APT_WINDOW_BINARY, APT_WINDOW_NON_BINARY, EntropyAccumulator, EntropySource,
    FallibleByteSource, HealthConfig, HealthError, HealthFailureReason, HealthState,
    MAX_ACCUMULATOR_SOURCES, MAX_ALPHA_BYTES, MIN_STARTUP_SAMPLES, MonitoredSource, QuorumPolicy,
    RbgRngExt, SampleAlphabet, SampleWidth, SeedSource, Sha3_512, SourceKind, SourceReadError,
    Sp90bHealthMonitor, XDRBG256_INIT_TARGET_MBIT, XDRBG256_RESEED_TARGET_MBIT,
    XDRBG512_INIT_TARGET_MBIT, XDRBG512_RESEED_TARGET_MBIT, Xdrbg256, Xdrbg512, XdrbgError,
    compute_apt_cutoff, compute_rct_cutoff, instantiate_xdrbg256_from_sources,
    instantiate_xdrbg512_from_sources, reseed_xdrbg256_from_sources, reseed_xdrbg512_from_sources,
    sample_uniform_u32, sample_uniform_u64, xdrbg_encode_tag,
};

#[derive(Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        assert!(bound > 0);
        (self.next_u64() % (bound as u64)) as usize
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

// ============================================================================
// 1. EXHAUSTIVE XDRBG TAG BIJECTION, SUFFIX PARSEABILITY & PRECONDITION BOUNDS
// ============================================================================

#[test]
fn xdrbg_tag_encoding_exhaustive_bijection_and_precondition_bounds() {
    // 1A. Exhaustive bijection over 100% of valid XDRBG pairs: {0, 1, 2} x {0..=84} = 255 pairs.
    let mut seen_pairs = BTreeSet::new();
    let mut seen_tags = BTreeSet::new();
    for domain in 0u8..=2 {
        for alpha_len in 0..=MAX_ALPHA_BYTES {
            let tag = xdrbg_encode_tag(domain, alpha_len).expect("valid XDRBG (domain, alpha_len)");
            assert!(tag <= 254, "tag 0xFF must never be emitted for domain <= 2");
            assert_eq!(tag / 85, domain, "Euclidean quotient must recover domain");
            assert_eq!(
                usize::from(tag % 85),
                alpha_len,
                "Euclidean remainder must recover alpha_len"
            );
            assert!(seen_pairs.insert((domain, alpha_len)));
            assert!(
                seen_tags.insert(tag),
                "duplicate tag {tag} at ({domain}, {alpha_len})"
            );
        }
    }
    assert_eq!(seen_pairs.len(), 3 * (MAX_ALPHA_BYTES + 1));
    assert_eq!(seen_tags, (0u8..=254).collect::<BTreeSet<_>>());

    // 1B. Exhaustive suffix-terminated parseability across colliding total lengths:
    // Any framed input `M || alpha || [encode(d, |alpha|)]` uniquely determines `(d, alpha, M)`.
    for total_body_len in 0usize..=92 {
        let mut encoded_messages = BTreeSet::new();
        let mut expected_count = 0usize;
        for domain in 0u8..=2 {
            let max_a = total_body_len.min(MAX_ALPHA_BYTES);
            for alpha_len in 0..=max_a {
                let msg_len = total_body_len - alpha_len;
                // Use identical payload byte 0x5A for both M and alpha so ONLY the trailing tag
                // byte can distinguish `(msg_len, alpha_len, domain)` partitions of equal length!
                let mut stream = vec![0x5Au8; msg_len + alpha_len];
                let tag = xdrbg_encode_tag(domain, alpha_len).unwrap();
                stream.push(tag);

                let last = *stream.last().unwrap();
                let parsed_domain = last / 85;
                let parsed_alpha_len = usize::from(last % 85);
                let body = &stream[..stream.len() - 1];
                let (parsed_m, parsed_alpha) = body.split_at(body.len() - parsed_alpha_len);
                assert_eq!(parsed_domain, domain);
                assert_eq!(parsed_alpha.len(), alpha_len);
                assert_eq!(parsed_m.len(), msg_len);

                assert!(
                    encoded_messages.insert(stream),
                    "collision between distinct (domain, msg_len, alpha_len) splits"
                );
                expected_count += 1;
            }
        }
        assert_eq!(encoded_messages.len(), expected_count);
    }

    // 1C. Exhaustive rejection across all u8 domains x alpha_len in 85..=65535 (16,755,456 pairs)
    // plus architectural usize upper boundaries.
    let mut rejected_count = 0u64;
    for domain in 0u8..=u8::MAX {
        for bad_len in (MAX_ALPHA_BYTES + 1)..=usize::from(u16::MAX) {
            assert_eq!(
                xdrbg_encode_tag(domain, bad_len),
                Err(XdrbgError::AlphaTooLong {
                    len: bad_len,
                    max: MAX_ALPHA_BYTES,
                })
            );
            rejected_count += 1;
        }
        for extreme_len in [65_536usize, 1 << 20, usize::MAX - 1, usize::MAX] {
            assert_eq!(
                xdrbg_encode_tag(domain, extreme_len),
                Err(XdrbgError::AlphaTooLong {
                    len: extreme_len,
                    max: MAX_ALPHA_BYTES,
                })
            );
        }
    }
    assert_eq!(
        rejected_count,
        256u64 * ((usize::from(u16::MAX) - MAX_ALPHA_BYTES) as u64)
    );

    // 1D. Explicit characterization of out-of-spec `domain >= 3` when `alpha_len <= 84`:
    // `xdrbg_encode_tag` assumes internal XDRBG domain `0..=2`. At `(3, 0)` it yields `Ok(255)`;
    // at `(3, 1)` (`3 * 85 + 1 = 256`), `u8` arithmetic panics when `debug_assertions` are enabled
    // and wraps to `Ok(0)` in release builds without overflow checks.
    assert_eq!(xdrbg_encode_tag(3, 0), Ok(255));
    let overflow_probe = catch_unwind(AssertUnwindSafe(|| {
        let d = std::hint::black_box(3u8);
        let a = std::hint::black_box(1usize);
        xdrbg_encode_tag(d, a)
    }));
    if cfg!(debug_assertions) {
        assert!(
            overflow_probe.is_err(),
            "debug build must trap u8 overflow on out-of-spec domain=3, alpha_len=1"
        );
    } else {
        assert_eq!(
            overflow_probe.expect("release build wraps u8 without overflow-checks"),
            Ok(0)
        );
    }
}

// ============================================================================
// 2. EXHAUSTIVE REDUCED-WIDTH LEMIRE SAMPLING & PRODUCTION RNG BOUNDARIES
// ============================================================================

/// Exact parameterized unsigned Lemire bounded-integer step matching `sample_uniform_u32/u64`
/// for arbitrary bit width `W_BITS` (`2 <= W_BITS <= 16`).
fn lemire_reduced_width_accept(w_bits: u32, upper_bound: u32, x: u32) -> Option<(u32, bool)> {
    let radix = 1u64 << w_bits;
    let mask = radix - 1;
    let s = u64::from(upper_bound);
    let m = u64::from(x) * s;
    let l = m & mask;
    let h = (m >> w_bits) as u32;
    if l >= s {
        // Fast path: accepted without computing threshold division
        return Some((h, true));
    }
    // Unsigned w-bit `upper_bound.wrapping_neg() % upper_bound`
    let neg_s_w = (radix - s) & mask;
    let threshold = neg_s_w % s;
    if l < threshold {
        None
    } else {
        Some((h, false))
    }
}

struct SliceByteSource<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> SliceByteSource<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, cursor: 0 }
    }
}

impl FallibleByteSource for SliceByteSource<'_> {
    type Error = &'static str;

    fn try_fill_rng_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        if self.cursor + dest.len() > self.bytes.len() {
            return Err("exhausted byte source");
        }
        dest.copy_from_slice(&self.bytes[self.cursor..self.cursor + dest.len()]);
        self.cursor += dest.len();
        Ok(())
    }
}

#[test]
fn lemire_unbiased_sampling_exhaustive_reduced_width_and_boundary_contracts() {
    // 2A. Exhaustive proof for w = 8 (all 254 bounds x 256 words = 65,024 pairs)
    // and w = 12 (all 4,094 bounds x 4,096 words = 16,769,024 pairs).
    for w_bits in [8u32, 12u32] {
        let radix = 1u32 << w_bits;
        let mut worst_rejected = 0u32;
        let mut worst_bound = 0u32;
        let mut counts = vec![0u32; radix as usize];

        for s in 2..radix {
            for slot in &mut counts[..s as usize] {
                *slot = 0;
            }
            let expected_q = radix / s;
            let expected_t = radix % s;
            let mut accepted = 0u32;
            let mut rejected = 0u32;
            let mut fast_accepted = 0u32;

            for x in 0..radix {
                match lemire_reduced_width_accept(w_bits, s, x) {
                    Some((h, used_fast_path)) => {
                        assert!(h < s, "output {h} out of range [0, {s})");
                        if used_fast_path {
                            fast_accepted += 1;
                        }
                        counts[h as usize] += 1;
                        accepted += 1;
                    }
                    None => {
                        rejected += 1;
                    }
                }
            }

            assert_eq!(accepted, expected_q * s);
            assert_eq!(rejected, expected_t);
            assert!(rejected < s && rejected < radix / 2);
            // Fast path `l >= s` accepts `(radix - s)` residues when `s` and `radix` are coprime,
            // and never accepts any rejected input (`l < expected_t < s`).
            assert!(fast_accepted <= accepted);

            for (r, &c) in counts[..s as usize].iter().enumerate() {
                assert_eq!(
                    c, expected_q,
                    "modulo bias detected at w={w_bits}, s={s}, residue={r}"
                );
            }

            if rejected > worst_rejected {
                worst_rejected = rejected;
                worst_bound = s;
            }
        }

        // Worst-case rejection across [2, 2^w - 1] is always s = 2^(w-1) + 1 with t = 2^(w-1) - 1
        assert_eq!(worst_bound, (radix / 2) + 1);
        assert_eq!(worst_rejected, (radix / 2) - 1);
    }

    // 2B. Direct production `sample_uniform_u32` and `sample_uniform_u64` contracts:
    // Degenerate bounds 0 and 1 must NOT invoke `next_word` at all.
    for bound32 in [0u32, 1u32] {
        let out = sample_uniform_u32::<&'static str>(bound32, || {
            panic!("next_word must not be called when upper_bound < 2")
        })
        .unwrap();
        assert_eq!(out, 0);
    }
    for bound64 in [0u64, 1u64] {
        let out = sample_uniform_u64::<&'static str>(bound64, || {
            panic!("next_word must not be called when upper_bound < 2")
        })
        .unwrap();
        assert_eq!(out, 0);
    }

    // u32::MAX (s = 2^32 - 1, threshold = (-s) % s = 1):
    // x = 0 -> m = 0, l = 0 < 1 (rejected); x = 1 -> h = 0, l = 2^32 - 1 >= 1 (accepted);
    // x = u32::MAX -> h = u32::MAX - 1, l = 1 >= 1 (accepted).
    {
        let words = [0u32, 1u32, u32::MAX];
        let mut idx = 0usize;
        assert_eq!(
            sample_uniform_u32::<()>(u32::MAX, || {
                let w = words[idx];
                idx += 1;
                Ok(w)
            })
            .unwrap(),
            0
        );
        assert_eq!(idx, 2, "x=0 must be rejected and x=1 accepted");
        assert_eq!(
            sample_uniform_u32::<()>(u32::MAX, || {
                let w = words[idx];
                idx += 1;
                Ok(w)
            })
            .unwrap(),
            u32::MAX - 1
        );
        assert_eq!(idx, 3);
    }

    // u64::MAX (s = 2^64 - 1, threshold = 1):
    {
        let words = [0u64, 1u64, u64::MAX];
        let mut idx = 0usize;
        assert_eq!(
            sample_uniform_u64::<()>(u64::MAX, || {
                let w = words[idx];
                idx += 1;
                Ok(w)
            })
            .unwrap(),
            0
        );
        assert_eq!(idx, 2, "x=0 must be rejected and x=1 accepted");
        assert_eq!(
            sample_uniform_u64::<()>(u64::MAX, || {
                let w = words[idx];
                idx += 1;
                Ok(w)
            })
            .unwrap(),
            u64::MAX - 1
        );
        assert_eq!(idx, 3);
    }

    // Worst-case rejection bound s32 = (1 << 31) + 1 = 0x8000_0001 -> threshold = 0x7FFF_FFFF (s - 2).
    // - x = 0x7FFF_FFFE -> m = x * (2^31 + 1) = (x << 31) + x:
    //   Wait: for even x = 2k, (2k << 31) mod 2^32 == 0, so l = x!
    //   Thus x = 0x7FFF_FFFE gives l = 0x7FFF_FFFE = threshold - 1 -> REJECTED!
    //   And x = 0x8000_0000 gives l = 0x8000_0000 = s - 1 (slow-path ACCEPTED, h = 0x4000_0000)!
    //   And x = 0x8000_0002 gives l = 0x8000_0002 > s (fast-path ACCEPTED)!
    {
        let s32 = (1u32 << 31) + 1;
        assert_eq!(s32.wrapping_neg() % s32, (1u32 << 31) - 1);
        let seq = [0x7FFF_FFFEu32, 0x8000_0000u32];
        let mut idx = 0usize;
        let out = sample_uniform_u32::<()>(s32, || {
            let v = seq[idx];
            idx += 1;
            Ok(v)
        })
        .unwrap();
        assert_eq!(idx, 2);
        assert_eq!(out, 0x4000_0000);
    }

    // Worst-case rejection bound s64 = (1 << 63) + 1 -> threshold = (1 << 63) - 1, plus Err propagation.
    {
        let s64 = (1u64 << 63) + 1;
        assert_eq!(s64.wrapping_neg() % s64, (1u64 << 63) - 1);
        let seq = [0x7FFF_FFFF_FFFF_FFFEu64, 0x8000_0000_0000_0000u64];
        let mut idx = 0usize;
        let out = sample_uniform_u64::<&'static str>(s64, || {
            let v = seq[idx];
            idx += 1;
            Ok(v)
        })
        .unwrap();
        assert_eq!(idx, 2);
        assert_eq!(out, 0x4000_0000_0000_0000);

        // Mid-rejection error propagation
        let mut calls = 0usize;
        let err = sample_uniform_u64::<&'static str>(s64, || {
            calls += 1;
            if calls == 1 {
                Ok(0) // l = 0 < threshold -> rejected
            } else {
                Err("entropy source failure on retry")
            }
        })
        .unwrap_err();
        assert_eq!(calls, 2);
        assert_eq!(err, "entropy source failure on retry");
    }

    // 2C. Exhaustive 4-element Fisher-Yates `try_shuffle` bijection (all 4! = 24 permutations):
    // For i = 3, 2, 1, `try_shuffle` draws `j_3 in 0..4`, `j_2 in 0..3`, `j_1 in 0..2`.
    // Choosing 64-bit word `w_k = ceil(2^64 * j / bound)` yields `(w_k * bound) >> 64 == j`
    // with `l >= bound` (accepted in 1 draw with zero rejections).
    let mut permutations = BTreeSet::new();
    for j3 in 0u128..4 {
        for j2 in 0u128..3 {
            for j1 in 0u128..2 {
                let choose_word = |j: u128, bound: u128| -> u64 {
                    // Pick midpoint of interval `[j * 2^64 / bound, (j + 1) * 2^64 / bound)`
                    // ensuring `l >= bound`.
                    let num = (j * (1u128 << 64)) + ((1u128 << 64) / (2 * bound));
                    (num / bound) as u64
                };
                let mut raw = Vec::with_capacity(24);
                raw.extend_from_slice(&choose_word(j3, 4).to_le_bytes());
                raw.extend_from_slice(&choose_word(j2, 3).to_le_bytes());
                raw.extend_from_slice(&choose_word(j1, 2).to_le_bytes());

                let mut src = SliceByteSource::new(&raw);
                let mut arr = [0u8, 1, 2, 3];
                src.try_shuffle(&mut arr).unwrap();
                assert_eq!(src.cursor, 24);
                permutations.insert(arr);
            }
        }
    }
    assert_eq!(
        permutations.len(),
        24,
        "Fisher-Yates over 4 elements must bijectively cover all 24 permutations"
    );

    // 0- and 1-element slices consume 0 bytes.
    let mut empty_src = SliceByteSource::new(&[]);
    let mut s0: [u8; 0] = [];
    let mut s1 = [42u8];
    empty_src.try_shuffle(&mut s0).unwrap();
    empty_src.try_shuffle(&mut s1).unwrap();
    assert_eq!(s1, [42u8]);
}

// ============================================================================
// 3. PURE-RUST EXACT RATIONAL / BIG-INT RCT & APT + U128 OVERFLOW PROOF CHECK
// ============================================================================

/// Minimal `#![forbid(unsafe_code)]` little-endian base-`2^32` unsigned big integer
/// for exact zero-rounding rational binomial tail verification (`p = 2^-H`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn from_u64(v: u64) -> Self {
        if v == 0 {
            Self::zero()
        } else if (v >> 32) == 0 {
            Self {
                limbs: vec![v as u32],
            }
        } else {
            Self {
                limbs: vec![v as u32, (v >> 32) as u32],
            }
        }
    }

    fn pow2(bit: usize) -> Self {
        let word_idx = bit / 32;
        let bit_idx = bit % 32;
        let mut limbs = vec![0u32; word_idx + 1];
        limbs[word_idx] = 1u32 << bit_idx;
        Self { limbs }
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn add_assign(&mut self, rhs: &Self) {
        let n = self.limbs.len().max(rhs.limbs.len());
        if self.limbs.len() < n {
            self.limbs.resize(n, 0);
        }
        let mut carry = 0u64;
        for (i, slot) in self.limbs.iter_mut().enumerate().take(n) {
            let r = rhs.limbs.get(i).copied().unwrap_or(0) as u64;
            let sum = (*slot as u64) + r + carry;
            *slot = sum as u32;
            carry = sum >> 32;
        }
        if carry != 0 {
            self.limbs.push(carry as u32);
        }
    }

    fn mul_u64(&self, factor: u64) -> Self {
        if self.limbs.is_empty() || factor == 0 {
            return Self::zero();
        }
        let f_lo = factor as u32 as u128;
        let f_hi = (factor >> 32) as u128;
        let mut out = vec![0u32; self.limbs.len() + 2];
        for (i, &limb) in self.limbs.iter().enumerate() {
            let l = limb as u128;
            let p0 = l * f_lo + (out[i] as u128);
            out[i] = p0 as u32;
            let p1 = l * f_hi + (out[i + 1] as u128) + (p0 >> 32);
            out[i + 1] = p1 as u32;
            let mut carry = (p1 >> 32) as u64;
            let mut k = i + 2;
            while carry != 0 {
                if k >= out.len() {
                    out.push(0);
                }
                let s = (out[k] as u64) + carry;
                out[k] = s as u32;
                carry = s >> 32;
                k += 1;
            }
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn div_exact_usize(&self, divisor: usize) -> Self {
        assert!(divisor > 0);
        let d = divisor as u64;
        let mut out = vec![0u32; self.limbs.len()];
        let mut rem = 0u64;
        for i in (0..self.limbs.len()).rev() {
            let cur = (rem << 32) | (self.limbs[i] as u64);
            out[i] = (cur / d) as u32;
            rem = cur % d;
        }
        assert_eq!(rem, 0, "binomial exact division had non-zero remainder");
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn le(&self, other: &Self) -> bool {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len() < other.limbs.len();
        }
        for i in (0..self.limbs.len()).rev() {
            if self.limbs[i] != other.limbs[i] {
                return self.limbs[i] < other.limbs[i];
            }
        }
        true
    }
}

/// Exact integer rational SP 800-90B APT cutoff for integer bit-rate `h_bits in 1..=64`
/// (`p = 2^-h_bits`):
/// `sum_{j=k+1}^W C(W, j) p^j (1 - p)^(W - j) <= 2^-alpha_exp`
/// `<=> sum_{j=k+1}^W C(W, j) (2^h_bits - 1)^(W - j) <= 2^(h_bits * W - alpha_exp)`.
fn exact_dyadic_apt_cutoff(window: usize, h_bits: u32, alpha_exp: u32) -> usize {
    assert!(window >= 2 && (1..=64).contains(&h_bits) && (1..=64).contains(&alpha_exp));
    let total_exp = (h_bits as usize) * window;
    if total_exp < (alpha_exp as usize) {
        // Minimum non-empty tail (j = window) has probability 2^(-h_bits * window) > 2^-alpha_exp,
        // so only the empty sum k = window satisfies <= 2^-alpha_exp -> clamped cutoff = window.
        return window;
    }

    let q_num: u64 = if h_bits == 64 {
        u64::MAX
    } else {
        (1u64 << h_bits) - 1
    };
    let threshold = BigUint::pow2(total_exp - (alpha_exp as usize));

    // Walk downwards from j = window:
    // term(window) = C(W, W) * q_num^0 = 1
    // term(j - 1)  = term(j) * j / (W - j + 1) * q_num
    let mut comb = BigUint::from_u64(1);
    let mut q_pow = BigUint::from_u64(1);
    let mut tail_sum = BigUint::zero();
    let mut best_k = window;

    for j in (1..=window).rev() {
        // Multiply comb * q_pow by keeping exact term directly:
        // At j = window: term = 1.
        if j == window {
            tail_sum.add_assign(&comb);
        } else {
            // Update from j+1 -> j: comb(W, j) = comb(W, j+1) * (j + 1) / (W - j)
            comb = comb.mul_u64((j + 1) as u64).div_exact_usize(window - j);
            q_pow = q_pow.mul_u64(q_num);
            // Compute product `comb * q_pow` limb-by-limb via repeated u64 chunks
            let term = big_mul(&comb, &q_pow);
            tail_sum.add_assign(&term);
        }

        if tail_sum.le(&threshold) {
            best_k = j - 1;
        } else {
            break;
        }
    }

    (1 + best_k).clamp(2, window)
}

fn big_mul(a: &BigUint, b: &BigUint) -> BigUint {
    if a.limbs.is_empty() || b.limbs.is_empty() {
        return BigUint::zero();
    }
    let mut out = vec![0u32; a.limbs.len() + b.limbs.len()];
    for (i, &la) in a.limbs.iter().enumerate() {
        let mut carry = 0u64;
        for (j, &lb) in b.limbs.iter().enumerate() {
            let prod = (la as u64) * (lb as u64) + (out[i + j] as u64) + carry;
            out[i + j] = prod as u32;
            carry = prod >> 32;
        }
        out[i + b.limbs.len()] += carry as u32;
    }
    let mut res = BigUint { limbs: out };
    res.trim();
    res
}

/// Replicates `clathrate-core`'s exact fixed-point `pow2_neg_q38` + recurrence to inspect
/// internal `weights[j]` and `num + den / 2` headroom directly across all valid inputs.
fn instrumented_apt_u128_stats(window: usize, h_mbit: u32) -> (u128, u128, u128) {
    const LN2_Q64: u128 = 12_786_308_645_202_655_651;
    const P_ONE: u128 = 1u128 << 38;
    const W_PEAK: u128 = 1u128 << 78;

    let h_capped = h_mbit.min(24_000);
    let q = h_capped / 1_000;
    let r = u128::from(h_capped % 1_000);
    let x_q60 = ((LN2_Q64 * r) / 1_000) >> 4;
    let one_q60 = 1u128 << 60;
    let mut term = one_q60;
    let mut acc = one_q60 as i128;
    for i in 1u128..=18 {
        term = ((term * x_q60) >> 60) / i;
        if term == 0 {
            break;
        }
        if (i & 1) == 1 {
            acc -= term as i128;
        } else {
            acc += term as i128;
        }
    }
    let shift = 22 + q;
    let p_raw = ((acc as u128) + (1u128 << (shift - 1))) >> shift;
    let p_q38 = p_raw.clamp(1, P_ONE - 1);
    let q_q38 = P_ONE - p_q38;

    let mode = ((((window as u128) + 1) * p_q38) >> 38) as usize;
    let mode = mode.min(window);

    let mut weights = vec![0u128; window + 1];
    weights[mode] = W_PEAK;

    let mut max_weight = W_PEAK;
    let mut max_rounded_num = 0u128;

    let mut j = mode;
    while j > 0 {
        let num = weights[j]
            .checked_mul(j as u128)
            .and_then(|v| v.checked_mul(q_q38))
            .expect("downward num overflowed u128");
        let den = ((window - j + 1) as u128) * p_q38;
        let rounded_num = num
            .checked_add(den / 2)
            .expect("downward num + den/2 overflowed u128");
        max_rounded_num = max_rounded_num.max(rounded_num);
        let w_prev = rounded_num / den;
        max_weight = max_weight.max(w_prev);
        weights[j - 1] = w_prev;
        if w_prev == 0 {
            break;
        }
        j -= 1;
    }

    let mut j = mode;
    while j < window {
        let num = weights[j]
            .checked_mul((window - j) as u128)
            .and_then(|v| v.checked_mul(p_q38))
            .expect("upward num overflowed u128");
        let den = ((j + 1) as u128) * q_q38;
        let rounded_num = num
            .checked_add(den / 2)
            .expect("upward num + den/2 overflowed u128");
        max_rounded_num = max_rounded_num.max(rounded_num);
        let w_next = rounded_num / den;
        max_weight = max_weight.max(w_next);
        weights[j + 1] = w_next;
        if w_next == 0 {
            break;
        }
        j += 1;
    }

    let total = weights
        .iter()
        .try_fold(0u128, |acc_w, &w| acc_w.checked_add(w))
        .expect("weight sum overflowed u128");

    (max_weight, max_rounded_num, total)
}

#[test]
fn sp800_90b_rct_exhaustive_grid_and_pure_rust_exact_rational_apt() {
    // 3A. Exhaustive `compute_rct_cutoff` verification across (1..=64) x (1..=64_000) = 4,096,000 pairs.
    let mut rct_pairs = 0u64;
    for alpha_exp in 1u32..=64 {
        let target = u64::from(alpha_exp) * 1_000;
        let mut prev_c = usize::MAX;
        for h_mbit in 1u32..=64_000 {
            let c = compute_rct_cutoff(h_mbit, alpha_exp);
            assert!(c >= 2, "RCT cutoff must be >= 2");
            let h = u64::from(h_mbit);
            assert!(
                ((c - 1) as u64) * h >= target,
                "RCT false-positive bound violated at e={alpha_exp}, h={h_mbit}, c={c}"
            );
            assert!(
                ((c - 2) as u64) * h < target,
                "RCT cutoff not minimal at e={alpha_exp}, h={h_mbit}, c={c}"
            );
            assert!(c <= prev_c, "RCT cutoff must be non-increasing in h_mbit");
            prev_c = c;
            rct_pairs += 1;
        }
    }
    assert_eq!(rct_pairs, 64 * 64_000);

    // 3B. Pure-Rust exact `BigUint` dyadic rational verification (`p = 2^-H`) across windows & alphas.
    let windows = [2usize, 3, 16, 64, APT_WINDOW_NON_BINARY];
    let alphas = [1u32, 20, 50, 64];
    let mut verified_dyadic = BTreeSet::new();

    for &w in &windows {
        for &e in &alphas {
            for h_bits in 1u32..=24 {
                let actual = compute_apt_cutoff(w, h_bits * 1_000, e);
                let exact = exact_dyadic_apt_cutoff(w, h_bits, e);
                assert_eq!(
                    actual, exact,
                    "Pure-Rust exact dyadic APT mismatch at W={w}, H={h_bits}, e={e}"
                );
                assert!(verified_dyadic.insert((w, h_bits, e)));
            }
        }
    }
    assert_eq!(verified_dyadic.len(), windows.len() * alphas.len() * 24);

    // Binary window W = 1024 at H = 1 bit (1,000 mbit) across all 4 alphas:
    for &e in &alphas {
        assert_eq!(
            compute_apt_cutoff(APT_WINDOW_BINARY, 1_000, e),
            exact_dyadic_apt_cutoff(APT_WINDOW_BINARY, 1, e),
            "Pure-Rust exact dyadic APT mismatch at W=1024, H=1, e={e}"
        );
    }

    // Characterize H = 25..=64 (`25,000..=64,000` mbit) on W = 512:
    // - At e = 20: exact match (`2 == 2`) across all H = 25..=64.
    // - At e = 50: `pow2_neg_q38` caps at 24_000 mbit (`actual == 4`), while exact dyadic cutoff
    //   is `3` for H = 25..=33 and `2` for H = 34..=64.
    for h_bits in 25u32..=64 {
        assert_eq!(
            compute_apt_cutoff(512, h_bits * 1_000, 20),
            exact_dyadic_apt_cutoff(512, h_bits, 20)
        );
        let actual_50 = compute_apt_cutoff(512, h_bits * 1_000, 50);
        let exact_50 = exact_dyadic_apt_cutoff(512, h_bits, 50);
        assert_eq!(actual_50, 4);
        if h_bits <= 33 {
            assert_eq!(exact_50, 3);
        } else {
            assert_eq!(exact_50, 2);
        }
    }

    // 3C. Exhaustive `u128` recurrence non-overflow, mode-peak unimodality (`w_j <= 2^78`),
    // and monotonicity verification across 65,000 `(W, h_mbit)` curves.
    const W_PEAK: u128 = 1u128 << 78;
    // Analytic AM-GM upper bound: ((W + 1) / 4) * 2^(78 + 38) + den/2 < 2^125 < u128::MAX
    let mut global_max_rounded_num = 0u128;
    let mut global_max_total = 0u128;

    for (w, max_h) in [
        (APT_WINDOW_BINARY, 1_000u32),
        (APT_WINDOW_NON_BINARY, 64_000u32),
    ] {
        let mut prev_20 = usize::MAX;
        let mut prev_50 = usize::MAX;
        for h in 1..=max_h {
            let (max_w, max_num, total) = instrumented_apt_u128_stats(w, h);
            assert_eq!(
                max_w, W_PEAK,
                "mode weight W_PEAK must strictly bound every weight w_j (w={w}, h={h})"
            );
            global_max_rounded_num = global_max_rounded_num.max(max_num);
            global_max_total = global_max_total.max(total);

            let c20 = compute_apt_cutoff(w, h, 20);
            let c50 = compute_apt_cutoff(w, h, 50);
            assert!((2..=w).contains(&c20) && (2..=w).contains(&c50));
            assert!(
                c20 <= c50,
                "intermittent cutoff must not exceed permanent cutoff (w={w}, h={h})"
            );
            assert!(c20 <= prev_20, "APT(e=20) must be non-increasing in h_mbit");
            assert!(c50 <= prev_50, "APT(e=50) must be non-increasing in h_mbit");
            prev_20 = c20;
            prev_50 = c50;
        }
    }

    assert_eq!(
        global_max_rounded_num,
        21_287_609_132_822_449_443_125_808_211_921_209_712u128
    );
    assert!(global_max_rounded_num < (1u128 << 125));
    assert!(global_max_total <= 1025u128 * W_PEAK);
}

// ============================================================================
// 4. FAIL-CLOSED EXTERNAL 160-DIGIT ARBITRARY-PRECISION PYTHON SWEEP (180K PTS)
// ============================================================================

#[test]
fn external_arbitrary_precision_python_health_cutoff_exhaustive_sweep() {
    if env::var("CLATHRATE_SKIP_EXTERNAL_PYTHON_MATH").as_deref() == Ok("1") {
        eprintln!(
            "EXPLICITLY SKIPPED external_arbitrary_precision_python_health_cutoff_exhaustive_sweep \
             because CLATHRATE_SKIP_EXTERNAL_PYTHON_MATH=1 was set"
        );
        return;
    }

    // Uses explicit `if ...: raise RuntimeError(...)` (never `assert`) so `PYTHONOPTIMIZE=2`
    // (`python3 -OO`) cannot elide any verification check.
    let py_script = r#"
import json, math, sys
from decimal import Decimal, getcontext

getcontext().prec = 160
if getcontext().prec < 160:
    raise RuntimeError("failed to configure 160-digit Decimal precision")

# The unit suite checks the private Rust constant and every Q38 value directly.
LN2_Q64 = 12786308645202655651
exact_ln2_q64 = Decimal(2).ln() * Decimal(1 << 64)
ln2_ulp_err = abs(Decimal(LN2_Q64) - exact_ln2_q64)
if not (Decimal("8.0") < ln2_ulp_err < Decimal("9.0")):
    raise RuntimeError(f"unexpected LN2_Q64 ULP error: {ln2_ulp_err}")

TWO_NEG_MILLI = [Decimal(2) ** (Decimal(-r) / Decimal(1000)) for r in range(1000)]
POW2_INV = [Decimal(1) / Decimal(1 << q) for q in range(65)]

def exact_p(h_mbit):
    return TWO_NEG_MILLI[h_mbit % 1000] * POW2_INV[h_mbit // 1000]

# Uniform IID 16-symbol source: the first sample is already a match.
def tail_numerator(n, first):
    return sum(math.comb(n, j) * 15**(n-j) for j in range(first, n+1))

if not (tail_numerator(512, 62) << 20 <= 16**512 < tail_numerator(512, 61) << 20):
    raise RuntimeError("unexpected 512-trial quantile")
if not (tail_numerator(511, 62) << 20 <= 16**511 < tail_numerator(511, 61) << 20):
    raise RuntimeError("expected 61 post-anchor matches to exceed nominal alpha")

# 2. Compute exact monotone step runs `[h_start, h_end, exact_cutoff]` for all 8 regimes (180,000 pts)
COMB_512 = [Decimal(math.comb(512, j)) for j in range(513)]
COMB_1024 = [Decimal(math.comb(1024, j)) for j in range(1025)]

def exact_tail_le_alpha(comb_tbl, window, h_mbit, k, alpha):
    if k >= window:
        return True
    if k < 0:
        return False
    p = exact_p(h_mbit)
    q = Decimal(1) - p
    j0 = k + 1
    term = comb_tbl[j0] * (p ** j0) * (q ** (window - j0))
    s = term
    if s > alpha:
        return False
    ratio = p / q
    for j in range(j0, window):
        r_step = (Decimal(window - j) * ratio) / Decimal(j + 1)
        term = term * r_step
        s += term
        if s > alpha:
            return False
        if r_step < Decimal("0.5") and (term * r_step) <= (alpha - s) * (Decimal(1) - r_step):
            return True
    return s <= alpha

def exact_step_runs(window, max_h, alpha_exp):
    comb_tbl = COMB_512 if window == 512 else COMB_1024
    alpha = Decimal(2) ** Decimal(-alpha_exp)
    cache = {}

    def eval_cutoff(h, k_min, k_max):
        if h in cache:
            return cache[h]
        lo = max(1, k_min)
        hi = min(window, k_max)
        while lo < hi:
            mid = (lo + hi) // 2
            if exact_tail_le_alpha(comb_tbl, window, h, mid, alpha):
                hi = mid
            else:
                lo = mid + 1
        c = max(2, min(window, 1 + lo))
        cache[h] = c
        return c

    out = [0] * (max_h + 1)
    c1 = eval_cutoff(1, 1, window)
    cN = eval_cutoff(max_h, 1, window)
    stack = [(1, max_h, c1, cN)]
    while stack:
        lo, hi, clo, chi = stack.pop()
        if clo == chi:
            out[lo:hi + 1] = [clo] * (hi - lo + 1)
        elif hi - lo <= 1:
            out[lo] = clo
            out[hi] = chi
        else:
            mid = (lo + hi) // 2
            cmid = eval_cutoff(mid, chi - 1, window if clo == window else clo - 1)
            cmid1 = eval_cutoff(mid + 1, chi - 1, window if cmid == window else cmid - 1)
            stack.append((lo, mid, clo, cmid))
            stack.append((mid + 1, hi, cmid1, chi))

    runs = []
    cur_s = 1
    cur_c = out[1]
    for h in range(2, max_h + 1):
        if out[h] != cur_c:
            runs.append([cur_s, h - 1, cur_c])
            cur_s = h
            cur_c = out[h]
    runs.append([cur_s, max_h, cur_c])
    return runs

regimes = [
    ("1024_1", 1024, 1, 1000),
    ("1024_20", 1024, 20, 1000),
    ("1024_50", 1024, 50, 1000),
    ("1024_64", 1024, 64, 1000),
    ("512_1", 512, 1, 24000),
    ("512_20", 512, 20, 64000),
    ("512_50", 512, 50, 64000),
    ("512_64", 512, 64, 24000),
]

payload = {
    "regimes": {name: exact_step_runs(w, mh, e) for (name, w, e, mh) in regimes},
}
print(json.dumps(payload, separators=(",", ":")))
"#;

    let run_py = |script: &str| -> std::io::Result<std::process::Output> {
        let invoke = |bin: &str| Command::new(bin).args(["-c", script]).output();
        #[cfg(not(windows))]
        {
            invoke("python3")
        }
        #[cfg(windows)]
        {
            match invoke("python") {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => invoke("python3"),
                Ok(out) if out.status.code() == Some(9009) => invoke("python3"),
                other => other,
            }
        }
    };

    // Negative self-check: a failing Python script must propagate its failure directly without masking.
    let neg_out = run_py("import sys; sys.stderr.write('clathrate-py-sentinel'); sys.exit(1)")
        .unwrap_or_else(|e| {
            panic!(
                "failed to invoke Python for external arbitrary-precision SP 800-90B verification \
                 (install Python 3 or set CLATHRATE_SKIP_EXTERNAL_PYTHON_MATH=1 for an explicit offline skip): {e}"
            )
        });
    assert!(
        !neg_out.status.success(),
        "failing Python check must not succeed"
    );
    assert!(
        String::from_utf8_lossy(&neg_out.stderr).contains("clathrate-py-sentinel"),
        "failing Python check stderr was masked: {:?}",
        String::from_utf8_lossy(&neg_out.stderr)
    );

    let output = run_py(py_script).expect("invoke Python arbitrary-precision health cutoff oracle");
    assert!(
        output.status.success(),
        "python3 arbitrary-precision health cutoff oracle failed (status {:?}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 json output");

    let parse_runs = |name: &str| -> Vec<(u32, u32, usize)> {
        let key = format!("\"{name}\":[[");
        let start = stdout
            .find(&key)
            .unwrap_or_else(|| panic!("missing regime {name}"))
            + key.len()
            - 2;
        let end_rel = stdout[start..]
            .find("]]")
            .expect("missing closing ]] for regime");
        let inner = &stdout[start + 2..start + end_rel];
        inner
            .split("],[")
            .map(|triple| {
                let mut parts = triple.split(',');
                let lo: u32 = parts.next().unwrap().parse().unwrap();
                let hi: u32 = parts.next().unwrap().parse().unwrap();
                let c: usize = parts.next().unwrap().parse().unwrap();
                assert!(parts.next().is_none());
                (lo, hi, c)
            })
            .collect()
    };

    let specs = [
        ("1024_1", 1024usize, 1u32, 1_000u32),
        ("1024_20", 1024, 20, 1_000),
        ("1024_50", 1024, 50, 1_000),
        ("1024_64", 1024, 64, 1_000),
        ("512_1", 512, 1, 24_000),
        ("512_20", 512, 20, 64_000),
        ("512_50", 512, 50, 64_000),
        ("512_64", 512, 64, 24_000),
    ];

    let mut seen_regimes = BTreeSet::new();
    let mut total_points_checked = 0u64;

    for &(name, window, alpha_exp, max_h) in &specs {
        let runs = parse_runs(name);
        let mut cursor = 1u32;
        let mut diffs = Vec::new();

        for &(lo, hi, exact_c) in &runs {
            assert_eq!(lo, cursor, "non-contiguous run in {name}");
            assert!(lo <= hi && hi <= max_h);
            for h in lo..=hi {
                let actual_c = compute_apt_cutoff(window, h, alpha_exp);
                if actual_c != exact_c {
                    diffs.push((h, actual_c, exact_c));
                }
                total_points_checked += 1;
            }
            cursor = hi + 1;
        }
        assert_eq!(cursor, max_h + 1, "incomplete h_mbit coverage in {name}");

        if name == "512_50" {
            // Exact pinned characterization of `pow2_neg_q38`'s `h_capped = 24_000` plateau:
            // - 0 discrepancies across 1..=24_802
            // - actual=4 vs exact=3 across 24_803..=33_498 (8,696 points)
            // - actual=4 vs exact=2 across 33_499..=64_000 (30,502 points)
            assert_eq!(diffs.len(), 39_198);
            assert_eq!(diffs.first().copied(), Some((24_803, 4, 3)));
            assert!(diffs.iter().all(|&(h, actual, exact)| {
                actual == 4
                    && ((24_803..=33_498).contains(&h) && exact == 3
                        || (33_499..=64_000).contains(&h) && exact == 2)
            }));
        } else {
            assert!(
                diffs.is_empty(),
                "unexpected APT cutoff discrepancy in {name}: {:?}",
                &diffs[..diffs.len().min(10)]
            );
        }

        assert!(seen_regimes.insert((window, alpha_exp, max_h)));
    }

    assert_eq!(seen_regimes.len(), 8);
    assert_eq!(total_points_checked, 180_000);
}

// ============================================================================
// 5. XDRBG STATE MACHINE, RESEED BOUNDS, ATOMICITY & ZEROIZATION MODEL CHECK
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct RefXdrbgStateModel {
    seeded: bool,
    calls_since_seed: u64,
    bytes_since_seed: u64,
    max_calls: u64,
    max_bytes: u64,
}

impl RefXdrbgStateModel {
    fn new(default_calls: u64, default_bytes: u64) -> Self {
        Self {
            seeded: false,
            calls_since_seed: 0,
            bytes_since_seed: 0,
            max_calls: default_calls,
            max_bytes: default_bytes,
        }
    }

    fn set_limits(&mut self, max_calls: u64, max_bytes: u64) {
        self.max_calls = max_calls;
        self.max_bytes = max_bytes;
    }

    fn instantiate(
        &mut self,
        seed_len: usize,
        alpha_len: usize,
        min_init: usize,
    ) -> Result<(), XdrbgError> {
        if seed_len < min_init {
            return Err(XdrbgError::SeedTooShort {
                len: seed_len,
                min_required: min_init,
            });
        }
        if alpha_len > MAX_ALPHA_BYTES {
            return Err(XdrbgError::AlphaTooLong {
                len: alpha_len,
                max: MAX_ALPHA_BYTES,
            });
        }
        self.seeded = true;
        self.calls_since_seed = 0;
        self.bytes_since_seed = 0;
        Ok(())
    }

    fn reseed(
        &mut self,
        seed_len: usize,
        alpha_len: usize,
        min_reseed: usize,
    ) -> Result<(), XdrbgError> {
        if !self.seeded {
            return Err(XdrbgError::NotInstantiated);
        }
        if seed_len < min_reseed {
            return Err(XdrbgError::SeedTooShort {
                len: seed_len,
                min_required: min_reseed,
            });
        }
        if alpha_len > MAX_ALPHA_BYTES {
            return Err(XdrbgError::AlphaTooLong {
                len: alpha_len,
                max: MAX_ALPHA_BYTES,
            });
        }
        self.calls_since_seed = 0;
        self.bytes_since_seed = 0;
        Ok(())
    }

    fn generate(&mut self, out_len: usize, alpha_len: usize) -> Result<(), XdrbgError> {
        if !self.seeded {
            return Err(XdrbgError::NotInstantiated);
        }
        if alpha_len > MAX_ALPHA_BYTES {
            return Err(XdrbgError::AlphaTooLong {
                len: alpha_len,
                max: MAX_ALPHA_BYTES,
            });
        }
        let projected = self.bytes_since_seed.saturating_add(out_len as u64);
        if self.calls_since_seed >= self.max_calls || projected > self.max_bytes {
            return Err(XdrbgError::ReseedRequired);
        }
        self.calls_since_seed += 1;
        self.bytes_since_seed = projected;
        Ok(())
    }

    fn zeroize_model(&mut self) {
        self.seeded = false;
        self.calls_since_seed = 0;
        self.bytes_since_seed = 0;
    }
}

#[test]
fn xdrbg_state_machine_reseed_bounds_atomicity_and_zeroization_model_check() {
    // 5A. Explicit boundary invariants on Xdrbg256 & Xdrbg512:
    // - Unseeded rejection priority (`NotInstantiated` precedes `AlphaTooLong`) & dest zeroization
    // - Failed `instantiate` / `reseed` / `generate` on a seeded DRBG is strictly atomic (state `V`
    //   and counters remain identical to an untouched twin DRBG)
    // - `max_calls = 0`, exact `max_bytes` equality vs `+1` byte vs `0`-byte ratchet at byte limit,
    //   `max_bytes = u64::MAX` saturation, `Zeroize`, and `Debug` secret redaction.
    {
        let mut drbg = Xdrbg256::new_unseeded();
        assert!(!drbg.is_instantiated());
        assert_eq!(
            drbg.reseed(&[0x11; 32], b""),
            Err(XdrbgError::NotInstantiated)
        );
        assert_eq!(
            drbg.reseed_unchecked(&[0x11; 4], b""),
            Err(XdrbgError::NotInstantiated)
        );

        let mut dirty = [0xEEu8; 37];
        assert_eq!(
            drbg.generate(&mut dirty, &[0xAAu8; 90]),
            Err(XdrbgError::NotInstantiated)
        );
        assert_eq!(dirty, [0u8; 37], "unseeded error must still zeroize dest");

        // Twin check for failed-operation state atomicity
        let mut twin = Xdrbg256::new_unseeded();
        drbg.instantiate(&[0x42u8; 48], b"atomicity").unwrap();
        twin.instantiate(&[0x42u8; 48], b"atomicity").unwrap();

        // Debug output must redact `v`
        let dbg = format!("{drbg:?}");
        assert!(dbg.contains("<redacted>") && !dbg.contains("42"));

        assert_eq!(
            drbg.instantiate(&[0x99u8; 47], b"short"),
            Err(XdrbgError::SeedTooShort {
                len: 47,
                min_required: 48
            })
        );
        assert_eq!(
            drbg.instantiate(&[0x99u8; 48], &[0x99u8; 85]),
            Err(XdrbgError::AlphaTooLong { len: 85, max: 84 })
        );
        assert_eq!(
            drbg.reseed(&[0x99u8; 31], b"short"),
            Err(XdrbgError::SeedTooShort {
                len: 31,
                min_required: 32
            })
        );
        assert_eq!(
            drbg.reseed(&[0x99u8; 32], &[0x99u8; 85]),
            Err(XdrbgError::AlphaTooLong { len: 85, max: 84 })
        );
        let mut dirty2 = [0xCCu8; 64];
        assert_eq!(
            drbg.generate(&mut dirty2, &[0x99u8; 85]),
            Err(XdrbgError::AlphaTooLong { len: 85, max: 84 })
        );
        assert_eq!(dirty2, [0u8; 64]);

        let mut out_drbg = [0u8; 400];
        let mut out_twin = [0u8; 400];
        drbg.generate(&mut out_drbg, b"verify-untouched").unwrap();
        twin.generate(&mut out_twin, b"verify-untouched").unwrap();
        assert_eq!(
            out_drbg, out_twin,
            "failed instantiate/reseed/generate mutated internal state V"
        );

        // Exact byte/call reseed boundary + 0-byte ratchet behavior
        drbg.set_reseed_limits(3, 100);
        twin.set_reseed_limits(3, 100);
        drbg.reseed(&[0x77u8; 32], b"limits").unwrap();
        twin.reseed(&[0x77u8; 32], b"limits").unwrap();

        let mut b100_a = [0u8; 100];
        let mut b100_b = [0u8; 100];
        drbg.generate(&mut b100_a, b"").unwrap(); // calls=1, bytes=100 == max_bytes
        twin.generate(&mut b100_b, b"").unwrap();
        assert_eq!(b100_a, b100_b);
        assert_eq!(drbg.calls_since_seed(), 1);
        assert_eq!(drbg.bytes_since_seed(), 100);

        // 1 more byte exceeds max_bytes (101 > 100) -> zeroizes dest & leaves V untouched!
        let mut one_byte = [0xFFu8; 1];
        assert_eq!(
            drbg.generate(&mut one_byte, b""),
            Err(XdrbgError::ReseedRequired)
        );
        assert_eq!(one_byte, [0u8; 1]);
        assert_eq!(drbg.calls_since_seed(), 1);
        assert_eq!(drbg.bytes_since_seed(), 100);

        // Empty generate (0 bytes) at bytes == max_bytes has projected_bytes == 100 <= 100 -> ratchets!
        drbg.generate(&mut [], b"ratchet-2").unwrap(); // calls=2, bytes=100
        twin.generate(&mut [], b"ratchet-2").unwrap();
        drbg.generate(&mut [], b"ratchet-3").unwrap(); // calls=3 == max_calls, bytes=100
        twin.generate(&mut [], b"ratchet-3").unwrap();

        // 4th call (even 0 bytes) hits calls_since_seed == max_calls -> ReseedRequired
        assert_eq!(
            drbg.generate(&mut [], b"ratchet-4"),
            Err(XdrbgError::ReseedRequired)
        );

        // Reseed restores full twin equivalence
        drbg.reseed(&[0x88u8; 32], b"recover").unwrap();
        twin.reseed(&[0x88u8; 32], b"recover").unwrap();
        let mut rec_a = [0u8; 64];
        let mut rec_b = [0u8; 64];
        drbg.generate(&mut rec_a, b"").unwrap();
        twin.generate(&mut rec_b, b"").unwrap();
        assert_eq!(rec_a, rec_b);

        // Zeroize wipes seeded flag & counters
        drbg.zeroize();
        assert!(!drbg.is_instantiated());
        assert_eq!(drbg.calls_since_seed(), 0);
        assert_eq!(drbg.bytes_since_seed(), 0);
        let mut post_zero = [0xAAu8; 16];
        assert_eq!(
            drbg.generate(&mut post_zero, b""),
            Err(XdrbgError::NotInstantiated)
        );
        assert_eq!(post_zero, [0u8; 16]);
    }

    // 5B. Deterministic seeded property-based model check (2,000 action traces across Xdrbg256 & Xdrbg512)
    let mut prng = SplitMix64::new(0x0530_3256_512A_11CE);
    let seed_buf = [0x3Cu8; 128];
    let alpha_buf = [0x5Au8; 96];

    for trace_idx in 0..2_000usize {
        let mut d256 = Xdrbg256::new_unseeded();
        let mut m256 = RefXdrbgStateModel::new(1 << 20, 64 * 1024 * 1024);

        let mut d512 = Xdrbg512::new_unseeded();
        let mut m512 = RefXdrbgStateModel::new(1 << 20, 64 * 1024 * 1024);

        let max_calls = [0u64, 1, 2, 4, u64::MAX][prng.next_usize(5)];
        let max_bytes = [0u64, 1, 64, 350, u64::MAX][prng.next_usize(5)];
        d256.set_reseed_limits(max_calls, max_bytes);
        m256.set_limits(max_calls, max_bytes);
        d512.set_reseed_limits(max_calls, max_bytes);
        m512.set_limits(max_calls, max_bytes);

        for _step in 0..16 {
            let op = prng.next_usize(5);
            let alpha_len = [0usize, 1, 42, 84, 85, 90][prng.next_usize(6)];
            match op {
                0 => {
                    // instantiate
                    let s256_len = [0usize, 47, 48, 64][prng.next_usize(4)];
                    let r1 = d256.instantiate(&seed_buf[..s256_len], &alpha_buf[..alpha_len]);
                    let e1 = m256.instantiate(s256_len, alpha_len, 48);
                    assert_eq!(r1, e1, "Xdrbg256 instantiate trace={trace_idx}");

                    let s512_len = [0usize, 95, 96, 128][prng.next_usize(4)];
                    let r2 = d512.instantiate(&seed_buf[..s512_len], &alpha_buf[..alpha_len]);
                    let e2 = m512.instantiate(s512_len, alpha_len, 96);
                    assert_eq!(r2, e2, "Xdrbg512 instantiate trace={trace_idx}");
                }
                1 => {
                    // reseed
                    let s256_len = [0usize, 31, 32, 64][prng.next_usize(4)];
                    let r1 = d256.reseed(&seed_buf[..s256_len], &alpha_buf[..alpha_len]);
                    let e1 = m256.reseed(s256_len, alpha_len, 32);
                    assert_eq!(r1, e1, "Xdrbg256 reseed trace={trace_idx}");

                    let s512_len = [0usize, 63, 64, 128][prng.next_usize(4)];
                    let r2 = d512.reseed(&seed_buf[..s512_len], &alpha_buf[..alpha_len]);
                    let e2 = m512.reseed(s512_len, alpha_len, 64);
                    assert_eq!(r2, e2, "Xdrbg512 reseed trace={trace_idx}");
                }
                2 | 3 => {
                    // generate
                    let out_len = [0usize, 1, 32, 64, 304, 344, 350][prng.next_usize(7)];
                    let mut buf256 = vec![0xD5u8; out_len];
                    let r1 = d256.generate(&mut buf256, &alpha_buf[..alpha_len]);
                    let e1 = m256.generate(out_len, alpha_len);
                    assert_eq!(r1, e1, "Xdrbg256 generate trace={trace_idx}");
                    if r1.is_err() {
                        assert!(
                            buf256.iter().all(|&b| b == 0),
                            "Xdrbg256 failed to zeroize dest on {:?}",
                            r1
                        );
                    }

                    let mut buf512 = vec![0xD5u8; out_len];
                    let r2 = d512.generate(&mut buf512, &alpha_buf[..alpha_len]);
                    let e2 = m512.generate(out_len, alpha_len);
                    assert_eq!(r2, e2, "Xdrbg512 generate trace={trace_idx}");
                    if r2.is_err() {
                        assert!(
                            buf512.iter().all(|&b| b == 0),
                            "Xdrbg512 failed to zeroize dest on {:?}",
                            r2
                        );
                    }
                }
                _ => {
                    // zeroize
                    d256.zeroize();
                    m256.zeroize_model();
                    d512.zeroize();
                    m512.zeroize_model();
                }
            }

            assert_eq!(d256.is_instantiated(), m256.seeded);
            assert_eq!(d256.calls_since_seed(), m256.calls_since_seed);
            assert_eq!(d256.bytes_since_seed(), m256.bytes_since_seed);

            assert_eq!(d512.is_instantiated(), m512.seeded);
            assert_eq!(d512.calls_since_seed(), m512.calls_since_seed);
            assert_eq!(d512.bytes_since_seed(), m512.bytes_since_seed);
        }
    }
}

// ============================================================================
// 6. SP 800-90B HEALTH MONITOR AUTOMATON & QUARANTINE LATCH MODEL CHECK
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefFault {
    Intermittent,
    Ongoing,
    Permanent,
}

#[derive(Clone, Debug)]
struct RefHealthAutomaton {
    startup_samples: usize,
    max_strikes: u32,
    rct_i: usize,
    rct_p: usize,
    apt_w: usize,
    apt_i: usize,
    apt_p: usize,
    rct_last: u64,
    rct_count: usize,
    apt_anchor: u64,
    apt_matches: usize,
    apt_pos: usize,
    apt_tripped: bool,
    state: HealthState,
}

impl RefHealthAutomaton {
    fn new(cfg: HealthConfig) -> Self {
        let rct_i = cfg.rct_intermittent_cutoff.max(2);
        let rct_p = cfg.rct_permanent_cutoff.max(rct_i);
        let apt_i = cfg.apt_intermittent_cutoff.max(2);
        let apt_p = cfg.apt_permanent_cutoff.max(apt_i);
        Self {
            startup_samples: cfg.startup_samples,
            max_strikes: cfg.max_intermittent_strikes,
            rct_i,
            rct_p,
            apt_w: cfg.alphabet.window_size(),
            apt_i,
            apt_p,
            rct_last: 0,
            rct_count: 0,
            apt_anchor: 0,
            apt_matches: 0,
            apt_pos: 0,
            apt_tripped: false,
            state: HealthState::Startup { consecutive_ok: 0 },
        }
    }

    fn latch(&mut self, reason: HealthFailureReason) -> HealthError {
        self.rct_last = 0;
        self.rct_count = 0;
        self.apt_anchor = 0;
        self.apt_matches = 0;
        self.apt_pos = 0;
        self.apt_tripped = false;
        self.state = HealthState::Quarantined(reason);
        HealthError::SourceQuarantined {
            source_id: "model",
            reason,
        }
    }

    fn step(&mut self, sample: u64) -> Result<(), HealthError> {
        if let HealthState::Quarantined(reason) = self.state {
            return Err(HealthError::SourceQuarantined {
                source_id: "model",
                reason,
            });
        }

        let rct_res = if self.rct_count == 0 {
            self.rct_last = sample;
            self.rct_count = 1;
            Ok(())
        } else if sample == self.rct_last {
            self.rct_count += 1;
            if self.rct_count >= self.rct_p {
                Err(RefFault::Permanent)
            } else if self.rct_count == self.rct_i {
                Err(RefFault::Intermittent)
            } else if self.rct_count > self.rct_i {
                Err(RefFault::Ongoing)
            } else {
                Ok(())
            }
        } else {
            self.rct_last = sample;
            self.rct_count = 1;
            Ok(())
        };

        let apt_res = if self.apt_pos == 0 {
            self.apt_anchor = sample;
            self.apt_matches = 1;
            self.apt_pos = 1;
            self.apt_tripped = false;
            Ok(())
        } else {
            self.apt_pos += 1;
            let mut fault = None;
            if sample == self.apt_anchor {
                self.apt_matches += 1;
                if self.apt_matches >= self.apt_p {
                    self.apt_anchor = 0;
                    self.apt_matches = 0;
                    self.apt_pos = 0;
                    self.apt_tripped = false;
                    fault = Some(RefFault::Permanent);
                } else if self.apt_matches >= self.apt_i {
                    if !self.apt_tripped {
                        self.apt_tripped = true;
                        fault = Some(RefFault::Intermittent);
                    } else {
                        fault = Some(RefFault::Ongoing);
                    }
                }
            }
            if !matches!(fault, Some(RefFault::Permanent)) && self.apt_pos >= self.apt_w {
                self.apt_anchor = 0;
                self.apt_matches = 0;
                self.apt_pos = 0;
                self.apt_tripped = false;
            }
            match fault {
                Some(f) => Err(f),
                None => Ok(()),
            }
        };

        if matches!(self.state, HealthState::Startup { .. })
            && (rct_res.is_err() || apt_res.is_err())
        {
            return Err(self.latch(HealthFailureReason::StartupFailed));
        }
        if matches!(rct_res, Err(RefFault::Permanent)) {
            return Err(self.latch(HealthFailureReason::RctPermanent));
        }
        if matches!(apt_res, Err(RefFault::Permanent)) {
            return Err(self.latch(HealthFailureReason::AptPermanent));
        }

        let new_strike = matches!(rct_res, Err(RefFault::Intermittent))
            || matches!(apt_res, Err(RefFault::Intermittent));
        let ongoing =
            matches!(rct_res, Err(RefFault::Ongoing)) || matches!(apt_res, Err(RefFault::Ongoing));

        if new_strike || ongoing {
            let prev = match self.state {
                HealthState::Recovering {
                    intermittent_strikes,
                    ..
                } => intermittent_strikes,
                _ => 0,
            };
            let strikes = if new_strike {
                prev.saturating_add(1)
            } else {
                prev
            };
            if strikes > self.max_strikes {
                return Err(self.latch(HealthFailureReason::RetryLimitExceeded));
            }
            self.state = HealthState::Recovering {
                consecutive_ok: 0,
                intermittent_strikes: strikes,
            };
            return Err(HealthError::IntermittentFault { source_id: "model" });
        }

        match self.state {
            HealthState::Startup { consecutive_ok } => {
                let next = consecutive_ok + 1;
                if next >= self.startup_samples {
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
                if next >= self.startup_samples {
                    self.state = HealthState::Healthy;
                } else {
                    self.state = HealthState::Recovering {
                        consecutive_ok: next,
                        intermittent_strikes,
                    };
                }
            }
            HealthState::Healthy => {}
            HealthState::Quarantined(_) => unreachable!(),
        }
        Ok(())
    }
}

#[test]
fn sp800_90b_health_monitor_state_machine_and_latch_permanence_model_check() {
    // 6A. HealthConfig::build boundary validation & h_mbit == 0 -> effective_h = 250 mapping
    for (width, max_mbit) in [
        (SampleWidth::U8, 8_000u32),
        (SampleWidth::U16, 16_000),
        (SampleWidth::U32, 32_000),
        (SampleWidth::U64, 64_000),
    ] {
        assert_eq!(width.max_entropy_mbit(), max_mbit);
        assert!(HealthConfig::standard(SampleAlphabet::NonBinary, width, max_mbit).is_ok());
        assert!(matches!(
            HealthConfig::standard(SampleAlphabet::NonBinary, width, max_mbit + 1),
            Err(HealthError::InvalidConfig(_))
        ));
    }

    assert!(HealthConfig::standard(SampleAlphabet::Binary, SampleWidth::U8, 1_000).is_ok());
    assert!(matches!(
        HealthConfig::standard(SampleAlphabet::Binary, SampleWidth::U8, 1_001),
        Err(HealthError::InvalidConfig(_))
    ));
    assert!(matches!(
        HealthConfig::build(
            SampleAlphabet::NonBinary,
            SampleWidth::U8,
            4_000,
            0,
            50,
            MIN_STARTUP_SAMPLES,
            3
        ),
        Err(HealthError::InvalidConfig(_))
    ));
    assert!(matches!(
        HealthConfig::build(
            SampleAlphabet::NonBinary,
            SampleWidth::U8,
            4_000,
            30,
            20,
            MIN_STARTUP_SAMPLES,
            3
        ),
        Err(HealthError::InvalidConfig(_))
    ));
    assert!(matches!(
        HealthConfig::build(
            SampleAlphabet::NonBinary,
            SampleWidth::U8,
            4_000,
            20,
            65,
            MIN_STARTUP_SAMPLES,
            3
        ),
        Err(HealthError::InvalidConfig(_))
    ));
    assert!(matches!(
        HealthConfig::build(
            SampleAlphabet::NonBinary,
            SampleWidth::U8,
            4_000,
            20,
            50,
            MIN_STARTUP_SAMPLES - 1,
            3
        ),
        Err(HealthError::InvalidConfig(_))
    ));

    let cfg_zero = HealthConfig::standard(SampleAlphabet::NonBinary, SampleWidth::U8, 0).unwrap();
    let cfg_250 = HealthConfig::standard(SampleAlphabet::NonBinary, SampleWidth::U8, 250).unwrap();
    assert_eq!(
        cfg_zero.rct_intermittent_cutoff,
        cfg_250.rct_intermittent_cutoff
    );
    assert_eq!(cfg_zero.rct_permanent_cutoff, cfg_250.rct_permanent_cutoff);
    assert_eq!(
        cfg_zero.apt_intermittent_cutoff,
        cfg_250.apt_intermittent_cutoff
    );
    assert_eq!(cfg_zero.apt_permanent_cutoff, cfg_250.apt_permanent_cutoff);

    // 6B. Explicit quarantine permanence across ALL 4 HealthFailureReason variants:
    // 1. StartupFailed (fault at sample 1023 during startup)
    // 2. RctPermanent (stuck run after reaching Healthy)
    // 3. AptPermanent (alternating anchor bias after reaching Healthy)
    // 4. RetryLimitExceeded (max_intermittent_strikes + 1 intermittent runs during Recovering)
    let mut observed_reasons = BTreeSet::new();

    // (1) StartupFailed on sample 1023 (0-indexed: after 1020 clean samples, 4 repeats at H=8.0 -> RCT=4)
    {
        let cfg =
            HealthConfig::standard(SampleAlphabet::NonBinary, SampleWidth::U8, 8_000).unwrap();
        assert_eq!(cfg.rct_intermittent_cutoff, 4);
        let mut mon = Sp90bHealthMonitor::new(cfg);
        for i in 0..1020u64 {
            mon.observe_sample((i % 250) + 1, "s").unwrap();
            assert!(!mon.is_healthy());
        }
        // 4 identical samples at indices 1020, 1021, 1022, 1023 (right before 1024th startup sample!)
        for _ in 0..3 {
            mon.observe_sample(0, "s").unwrap();
        }
        let err = mon.observe_sample(0, "s").unwrap_err();
        assert_eq!(
            err,
            HealthError::SourceQuarantined {
                source_id: "s",
                reason: HealthFailureReason::StartupFailed
            }
        );
        observed_reasons.insert("StartupFailed");
        for k in 0..2048u64 {
            assert_eq!(
                mon.observe_sample(k, "s"),
                Err(HealthError::SourceQuarantined {
                    source_id: "s",
                    reason: HealthFailureReason::StartupFailed
                })
            );
        }
    }

    // (2) RctPermanent (continuous stuck run: hits Intermittent once, OngoingStuckRun in between, then RctPermanent)
    {
        let cfg =
            HealthConfig::standard(SampleAlphabet::NonBinary, SampleWidth::U8, 8_000).unwrap();
        // At H=8.0: rct_i = 4, rct_p = 8
        assert_eq!(
            (cfg.rct_intermittent_cutoff, cfg.rct_permanent_cutoff),
            (4, 8)
        );
        let mut mon = Sp90bHealthMonitor::new(cfg);
        for i in 0..1024u64 {
            mon.observe_sample(i + 1, "s").unwrap();
        }
        assert_eq!(mon.state(), HealthState::Healthy);

        for step in 1..=8usize {
            let res = mon.observe_sample(0x77, "s");
            if step < 4 {
                assert!(res.is_ok());
            } else if step < 8 {
                assert_eq!(res, Err(HealthError::IntermittentFault { source_id: "s" }));
                assert_eq!(
                    mon.state(),
                    HealthState::Recovering {
                        consecutive_ok: 0,
                        intermittent_strikes: 1,
                    }
                );
            } else {
                assert_eq!(
                    res,
                    Err(HealthError::SourceQuarantined {
                        source_id: "s",
                        reason: HealthFailureReason::RctPermanent,
                    })
                );
            }
        }
        observed_reasons.insert("RctPermanent");
        for k in 0..2048u64 {
            assert_eq!(
                mon.observe_sample(k, "s"),
                Err(HealthError::SourceQuarantined {
                    source_id: "s",
                    reason: HealthFailureReason::RctPermanent,
                })
            );
        }
    }

    // (3) AptPermanent (alternating anchor stream evades RCT while escalating APT to permanent)
    {
        let cfg =
            HealthConfig::standard(SampleAlphabet::NonBinary, SampleWidth::U8, 8_000).unwrap();
        let mut mon = Sp90bHealthMonitor::new(cfg);
        // Reach Healthy aligned to start of new 512-sample APT window (1024 == 2 * 512)
        for i in 0..1024u64 {
            mon.observe_sample((i % 200) + 1, "s").unwrap();
        }
        assert_eq!(mon.state(), HealthState::Healthy);

        let mut hit_apt_perm = false;
        for step in 0..256u64 {
            let sym = if step % 2 == 0 {
                0xAA
            } else {
                (step % 100) + 1
            };
            if let Err(HealthError::SourceQuarantined {
                reason: HealthFailureReason::AptPermanent,
                ..
            }) = mon.observe_sample(sym, "s")
            {
                hit_apt_perm = true;
                break;
            }
        }
        assert!(hit_apt_perm);
        observed_reasons.insert("AptPermanent");
        for k in 0..2048u64 {
            assert_eq!(
                mon.observe_sample(k, "s"),
                Err(HealthError::SourceQuarantined {
                    source_id: "s",
                    reason: HealthFailureReason::AptPermanent,
                })
            );
        }
    }

    // (4) RetryLimitExceeded + verification that full 1024-sample recovery resets strike counter
    {
        let cfg = HealthConfig::build(
            SampleAlphabet::NonBinary,
            SampleWidth::U8,
            8_000,
            20,
            50,
            MIN_STARTUP_SAMPLES,
            2, // max_intermittent_strikes = 2
        )
        .unwrap();
        let mut mon = Sp90bHealthMonitor::new(cfg);
        for i in 0..1024u64 {
            mon.observe_sample(i + 1, "s").unwrap();
        }
        // Trigger 2 intermittent strikes, then recover fully over 1024 clean samples -> Healthy!
        for strike in 1..=2u32 {
            let sym = 10_000 + u64::from(strike);
            for _ in 0..3 {
                mon.observe_sample(sym, "s").unwrap();
            }
            assert_eq!(
                mon.observe_sample(sym, "s"),
                Err(HealthError::IntermittentFault { source_id: "s" })
            );
            assert_eq!(
                mon.state(),
                HealthState::Recovering {
                    consecutive_ok: 0,
                    intermittent_strikes: strike,
                }
            );
            // Break run with 10 clean samples (< 1024)
            for j in 0..10u64 {
                mon.observe_sample(20_000 + u64::from(strike) * 100 + j, "s")
                    .unwrap();
            }
        }
        // Complete remaining 1014 clean samples to reach 1024 consecutive OK -> Healthy (resets strikes!)
        for j in 0..1014u64 {
            mon.observe_sample(50_000 + j, "s").unwrap();
        }
        assert_eq!(mon.state(), HealthState::Healthy);

        // Now trigger 3 intermittent runs without completing 1024 recovery samples -> RetryLimitExceeded!
        for strike in 1..=3u32 {
            let sym = 90_000 + u64::from(strike);
            for _ in 0..3 {
                mon.observe_sample(sym, "s").unwrap();
            }
            let res = mon.observe_sample(sym, "s");
            if strike <= 2 {
                assert_eq!(res, Err(HealthError::IntermittentFault { source_id: "s" }));
                mon.observe_sample(99_000 + u64::from(strike), "s").unwrap();
            } else {
                assert_eq!(
                    res,
                    Err(HealthError::SourceQuarantined {
                        source_id: "s",
                        reason: HealthFailureReason::RetryLimitExceeded,
                    })
                );
            }
        }
        observed_reasons.insert("RetryLimitExceeded");
        for k in 0..2048u64 {
            assert_eq!(
                mon.observe_sample(k, "s"),
                Err(HealthError::SourceQuarantined {
                    source_id: "s",
                    reason: HealthFailureReason::RetryLimitExceeded,
                })
            );
        }
    }
    assert_eq!(observed_reasons.len(), 4);

    // 6C. Deterministic seeded property-based lock-step check (2,000 traces x 160 samples)
    // using tight artificial cutoffs in HealthConfig so Startup, Healthy, Recovering, and all 4
    // Quarantine transitions are densely exercised.
    let mut prng = SplitMix64::new(0x090B_A978_C757_A7E5);
    for trace in 0..2_000usize {
        let cfg = HealthConfig {
            alphabet: if trace % 2 == 0 {
                SampleAlphabet::NonBinary
            } else {
                SampleAlphabet::Binary
            },
            startup_samples: 16,
            rct_intermittent_cutoff: 3,
            rct_permanent_cutoff: 5,
            apt_intermittent_cutoff: 10,
            apt_permanent_cutoff: 14,
            max_intermittent_strikes: (trace % 3) as u32,
        };
        let mut dut = Sp90bHealthMonitor::new(cfg);
        let mut model = RefHealthAutomaton::new(cfg);

        let alphabet_mod = [2u64, 4, 8, 32][prng.next_usize(4)];
        for step in 0..160usize {
            let sym = prng.next_u64() % alphabet_mod;
            let r_dut = dut.observe_sample(sym, "model");
            let r_mod = model.step(sym);
            assert_eq!(
                r_dut, r_mod,
                "Sp90bHealthMonitor result mismatch at trace={trace}, step={step}"
            );
            assert_eq!(
                dut.state(),
                model.state,
                "Sp90bHealthMonitor state mismatch at trace={trace}, step={step}"
            );
        }
    }
}

// ============================================================================
// 7. ENTROPY ACCUMULATOR FRAMING INJECTIVITY, ACCOUNTING, QUORUM & RESTARTS
// ============================================================================

const CONDITIONER_HEADER: &[u8] = b"CLATHRATE-SP800-90B-SHA3-512-CONDITIONER-v1:";

#[derive(Clone, Debug, PartialEq, Eq)]
struct CanonicalFrame {
    source_index: u8,
    kind: SourceKind,
    source_id: Vec<u8>,
    raw_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CanonicalConditionerBlock {
    purpose_label: Vec<u8>,
    frames: Vec<CanonicalFrame>,
    credited_mbit: u64,
    out_len: u64,
    counter_u32: u32,
}

fn encode_conditioner_preimage(block: &CanonicalConditionerBlock) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(CONDITIONER_HEADER);
    buf.extend_from_slice(&(block.purpose_label.len() as u64).to_le_bytes());
    buf.extend_from_slice(&block.purpose_label);
    for f in &block.frames {
        let kind_tag = match f.kind {
            SourceKind::Physical => 0x50u8,
            SourceKind::NonPhysical => 0x4Eu8,
        };
        buf.extend_from_slice(&[0xA5, f.source_index, kind_tag]);
        buf.extend_from_slice(
            &u32::try_from(f.source_id.len())
                .expect("u32 id len")
                .to_le_bytes(),
        );
        buf.extend_from_slice(&f.source_id);
        buf.extend_from_slice(
            &u32::try_from(f.raw_bytes.len())
                .expect("u32 raw len")
                .to_le_bytes(),
        );
        buf.extend_from_slice(&f.raw_bytes);
    }
    buf.extend_from_slice(&block.credited_mbit.to_le_bytes());
    buf.extend_from_slice(&(block.frames.len() as u64).to_le_bytes());
    buf.extend_from_slice(&block.out_len.to_le_bytes());
    buf.extend_from_slice(&block.counter_u32.to_le_bytes());
    buf
}

/// Explicit left-inverse parser proving that `encode_conditioner_preimage` is strictly injective
/// over all bounded transcripts (`|source_id| <= u32::MAX`, `|raw_bytes| <= u32::MAX`,
/// `frames.len() < u64::MAX`), even when arbitrary `0xA5` markers or fake headers appear inside
/// `purpose_label`, `source_id`, or `raw_bytes`.
fn parse_conditioner_preimage(bytes: &[u8]) -> Result<CanonicalConditionerBlock, &'static str> {
    if !bytes.starts_with(CONDITIONER_HEADER) {
        return Err("missing conditioner header");
    }
    // Minimum length: header (44) + purpose_len (8) + trailer (8 + 8 + 8 + 4 = 28) = 80 bytes
    if bytes.len() < CONDITIONER_HEADER.len() + 8 + 28 {
        return Err("truncated preimage");
    }
    let trailer_start = bytes.len() - 28;
    let credited_mbit =
        u64::from_le_bytes(bytes[trailer_start..trailer_start + 8].try_into().unwrap());
    let n_frames = u64::from_le_bytes(
        bytes[trailer_start + 8..trailer_start + 16]
            .try_into()
            .unwrap(),
    ) as usize;
    let out_len = u64::from_le_bytes(
        bytes[trailer_start + 16..trailer_start + 24]
            .try_into()
            .unwrap(),
    );
    let counter_u32 = u32::from_le_bytes(
        bytes[trailer_start + 24..trailer_start + 28]
            .try_into()
            .unwrap(),
    );

    let mut pos = CONDITIONER_HEADER.len();
    let purpose_len = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap()) as usize;
    pos += 8;
    if pos + purpose_len > trailer_start {
        return Err("purpose_label overflows trailer");
    }
    let purpose_label = bytes[pos..pos + purpose_len].to_vec();
    pos += purpose_len;

    let mut frames = Vec::with_capacity(n_frames);
    for _ in 0..n_frames {
        if pos + 3 + 4 > trailer_start {
            return Err("truncated frame header");
        }
        if bytes[pos] != 0xA5 {
            return Err("missing 0xA5 frame magic");
        }
        let source_index = bytes[pos + 1];
        let kind = match bytes[pos + 2] {
            0x50 => SourceKind::Physical,
            0x4E => SourceKind::NonPhysical,
            _ => return Err("invalid SourceKind tag"),
        };
        pos += 3;

        let id_len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + id_len + 4 > trailer_start {
            return Err("source_id overflows frame");
        }
        let source_id = bytes[pos..pos + id_len].to_vec();
        pos += id_len;

        let raw_len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + raw_len > trailer_start {
            return Err("raw_bytes overflows trailer");
        }
        let raw_bytes = bytes[pos..pos + raw_len].to_vec();
        pos += raw_len;

        frames.push(CanonicalFrame {
            source_index,
            kind,
            source_id,
            raw_bytes,
        });
    }

    if pos != trailer_start {
        return Err("unconsumed bytes before trailer");
    }

    Ok(CanonicalConditionerBlock {
        purpose_label,
        frames,
        credited_mbit,
        out_len,
        counter_u32,
    })
}

struct MockSeedSource {
    id: &'static str,
    kind: SourceKind,
    state: HealthState,
    h_mbit_per_sample: u32,
    batch_bytes: Vec<u8>,
    batch_mbit: u64,
    fail_on_pull: Option<(usize, HealthError)>,
    pulls: usize,
    ensure_healthy_calls: usize,
}

impl MockSeedSource {
    fn healthy(
        id: &'static str,
        kind: SourceKind,
        h_mbit_per_sample: u32,
        fill: u8,
        mbit: u64,
    ) -> Self {
        Self {
            id,
            kind,
            state: HealthState::Healthy,
            h_mbit_per_sample,
            batch_bytes: vec![fill; 32],
            batch_mbit: mbit,
            fail_on_pull: None,
            pulls: 0,
            ensure_healthy_calls: 0,
        }
    }
}

impl SeedSource for MockSeedSource {
    fn id(&self) -> &'static str {
        self.id
    }
    fn kind(&self) -> SourceKind {
        self.kind
    }
    fn state(&self) -> HealthState {
        self.state
    }
    fn min_entropy_mbit_per_sample(&self) -> u32 {
        self.h_mbit_per_sample
    }
    fn ensure_healthy(&mut self) -> Result<(), HealthError> {
        self.ensure_healthy_calls += 1;
        match self.state {
            HealthState::Quarantined(reason) => Err(HealthError::SourceQuarantined {
                source_id: self.id,
                reason,
            }),
            _ => {
                self.state = HealthState::Healthy;
                Ok(())
            }
        }
    }
    fn pull_healthy_batch(&mut self, dest: &mut [u8]) -> Result<(usize, u64), HealthError> {
        let call_idx = self.pulls;
        self.pulls += 1;
        if let Some((target_pull, err)) = self.fail_on_pull {
            if call_idx == target_pull {
                dest.zeroize();
                if let HealthError::SourceQuarantined { reason, .. } = err {
                    self.state = HealthState::Quarantined(reason);
                } else {
                    self.state = HealthState::Recovering {
                        consecutive_ok: 0,
                        intermittent_strikes: 1,
                    };
                }
                return Err(err);
            }
        }
        let n = self.batch_bytes.len().min(dest.len());
        dest[..n].copy_from_slice(&self.batch_bytes[..n]);
        // Advance payload byte deterministically so restarts observe post-recovery data
        for b in &mut self.batch_bytes {
            *b = b.wrapping_add(1);
        }
        Ok((n, self.batch_mbit))
    }
}

struct BadRawSource {
    mode: u8,
    counter: u32,
}

impl EntropySource for BadRawSource {
    fn id(&self) -> &'static str {
        "bad-raw"
    }
    fn kind(&self) -> SourceKind {
        SourceKind::Physical
    }
    fn sample_width(&self) -> SampleWidth {
        SampleWidth::U32
    }
    fn min_entropy_mbit_per_sample(&self) -> u32 {
        4_000
    }
    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
        dest.fill(0xAB);
        match self.mode {
            0 => Err(SourceReadError), // raw read error
            1 => Ok(0),                // 0-byte read
            2 => Ok(3),                // unaligned 3-byte read for U32 (4-byte width)
            _ => {
                for chunk in dest.chunks_exact_mut(4) {
                    self.counter = self.counter.wrapping_add(1);
                    chunk.copy_from_slice(&self.counter.to_le_bytes());
                }
                Ok((dest.len() / 4) * 4)
            }
        }
    }
}

#[test]
fn entropy_accumulator_injectivity_accounting_quorum_and_restart_invariants() {
    // 7A. Bijective left-inverse framing parser + mutation non-collision across 2,000 adversarial transcripts
    let mut prng = SplitMix64::new(0xC04D_1710_4E8F_8A3E);
    let adversarial_tokens: &[&[u8]] = &[
        b"",
        b"\x00",
        b"\xA5\x00\x50\x04\x00\x00\x00fake",
        CONDITIONER_HEADER,
        b"id-prefix",
    ];

    for _ in 0..2_000 {
        let mut purpose = adversarial_tokens[prng.next_usize(adversarial_tokens.len())].to_vec();
        let extra_len = prng.next_usize(24);
        let mut extra = vec![0u8; extra_len];
        prng.fill_bytes(&mut extra);
        purpose.extend_from_slice(&extra);

        let n_frames = prng.next_usize(6);
        let mut frames = Vec::with_capacity(n_frames);
        for _ in 0..n_frames {
            let id_len = prng.next_usize(20);
            let mut source_id = vec![0u8; id_len];
            prng.fill_bytes(&mut source_id);
            if prng.next_usize(3) == 0 {
                source_id.extend_from_slice(b"\xA5\x01\x4E");
            }

            let raw_len = prng.next_usize(65);
            let mut raw_bytes = vec![0u8; raw_len];
            prng.fill_bytes(&mut raw_bytes);

            frames.push(CanonicalFrame {
                source_index: (prng.next_usize(16)) as u8,
                kind: if prng.next_usize(2) == 0 {
                    SourceKind::Physical
                } else {
                    SourceKind::NonPhysical
                },
                source_id,
                raw_bytes,
            });
        }

        let block = CanonicalConditionerBlock {
            purpose_label: purpose,
            frames,
            credited_mbit: prng.next_u64(),
            out_len: (prng.next_usize(200) + 1) as u64,
            counter_u32: (prng.next_usize(4) + 1) as u32,
        };

        let encoded = encode_conditioner_preimage(&block);
        let decoded = parse_conditioner_preimage(&encoded).expect("valid canonical preimage");
        assert_eq!(
            decoded, block,
            "left-inverse parser failed to recover exact transcript"
        );

        // Boundary-shift ambiguity probe: shifting 1 byte from `raw_bytes` into `source_id`
        // (preserving `source_id || raw_bytes` concatenation!) MUST produce a distinct preimage.
        if let Some(first) = block.frames.first() {
            if !first.raw_bytes.is_empty() {
                let mut shifted = block.clone();
                let moved = shifted.frames[0].raw_bytes.remove(0);
                shifted.frames[0].source_id.push(moved);
                let shifted_encoded = encode_conditioner_preimage(&shifted);
                assert_ne!(encoded, shifted_encoded);
                assert_ne!(
                    Sha3_512::digest(&encoded),
                    Sha3_512::digest(&shifted_encoded)
                );
            }
        }
    }

    // Exercise the public collection path with representable IDs and one full source round.
    let ids = [
        "",
        "id",
        "id\0prefix",
        "\u{a5}PN",
        "CLATHRATE-SP800-90B-SHA3-512-CONDITIONER-v1:",
    ];
    for _ in 0..2_000 {
        let mut purpose_label = vec![0; prng.next_usize(65)];
        prng.fill_bytes(&mut purpose_label);
        let mut sources = Vec::new();
        let mut frames = Vec::new();
        let mut credited_mbit = 0;
        for index in 0..=prng.next_usize(MAX_ACCUMULATOR_SOURCES) {
            let id = ids[prng.next_usize(ids.len())];
            let kind = if prng.next_usize(2) == 0 {
                SourceKind::Physical
            } else {
                SourceKind::NonPhysical
            };
            let mut raw_bytes = vec![0; 1 + prng.next_usize(64)];
            prng.fill_bytes(&mut raw_bytes);
            let credit = raw_bytes.len() as u64 * 500;
            credited_mbit += credit;
            let mut src = MockSeedSource::healthy(id, kind, 500, 0, credit);
            src.batch_bytes.clone_from(&raw_bytes);
            sources.push(src);
            frames.push(CanonicalFrame {
                source_index: index as u8,
                kind,
                source_id: id.as_bytes().to_vec(),
                raw_bytes,
            });
        }
        let mut block = CanonicalConditionerBlock {
            purpose_label,
            frames,
            credited_mbit,
            out_len: 1 + prng.next_usize(200) as u64,
            counter_u32: 1,
        };
        let mut actual = vec![0; block.out_len as usize];
        let mut refs: Vec<&mut dyn SeedSource> = sources
            .iter_mut()
            .map(|s| s as &mut dyn SeedSource)
            .collect();
        let credit = EntropyAccumulator::collect_conditioned_seed(
            &mut refs,
            credited_mbit,
            QuorumPolicy::default(),
            &block.purpose_label,
            &mut actual,
        )
        .unwrap();
        assert_eq!(credit, credited_mbit);
        for chunk in actual.chunks(64) {
            let encoded = encode_conditioner_preimage(&block);
            assert_eq!(parse_conditioner_preimage(&encoded).unwrap(), block);
            assert_eq!(chunk, &Sha3_512::digest(&encoded)[..chunk.len()]);
            block.counter_u32 += 1;
        }
    }

    // 7B. MonitoredSource alignment & raw-read error zeroization checks
    {
        let mut s_small = MonitoredSource::with_standard_health(BadRawSource {
            mode: 3,
            counter: 0,
        })
        .unwrap();
        s_small.ensure_healthy().unwrap();
        let mut tiny = [0xFFu8; 3]; // smaller than SampleWidth::U32 (4 bytes)
        assert!(matches!(
            s_small.pull_healthy_batch(&mut tiny),
            Err(HealthError::InvalidConfig(_))
        ));

        for (mode, expected_unaligned) in [(0u8, false), (1u8, true), (2u8, true)] {
            // Case 1: Fault during Startup (`!is_healthy()`): `ensure_healthy()` fails on internal
            // `discard_buf` without ever passing `out` to `pull_raw_bytes` (`0xAB` never enters `out`).
            let cfg =
                HealthConfig::standard(SampleAlphabet::NonBinary, SampleWidth::U32, 4_000).unwrap();
            let mut mon_startup = MonitoredSource::new(BadRawSource { mode, counter: 0 }, cfg);
            let mut untouched = [0xCCu8; 16];
            let err = mon_startup.pull_healthy_batch(&mut untouched).unwrap_err();
            if expected_unaligned {
                assert!(matches!(
                    err,
                    HealthError::UnalignedSampleRead { width: 4, .. }
                ));
            } else {
                assert_eq!(
                    err,
                    HealthError::SourceReadFailed {
                        source_id: "bad-raw"
                    }
                );
            }
            assert_eq!(untouched, [0xCCu8; 16]);

            // Case 2: Fault AFTER reaching `Healthy`: `pull_raw_bytes` dirties `out` with `0xAB`,
            // and `pull_and_validate_once` MUST zeroize `out` to `[0u8; 16]` before returning Err.
            let mut mon_live = MonitoredSource::new(
                BadRawSource {
                    mode: 3,
                    counter: 0,
                },
                cfg,
            );
            mon_live.ensure_healthy().unwrap();
            mon_live.inner_mut().mode = mode;
            let mut out = [0xCCu8; 16];
            let err2 = mon_live.pull_healthy_batch(&mut out).unwrap_err();
            assert_eq!(err, err2);
            assert_eq!(out, [0u8; 16], "dirty raw read buffer must be zeroized");
        }
    }

    // 7C. EntropyAccumulator error zeroization, >16 sources, min_healthy_sources=0, quorum,
    // 0-credit auxiliary mixing, and mid-collection fault restart discarding partial transcripts.
    {
        // TooManySources (> 16) zeroizes conditioned_out
        let mut many: Vec<MockSeedSource> = (0..17)
            .map(|_| MockSeedSource::healthy("s", SourceKind::Physical, 4_000, 0x11, 64_000))
            .collect();
        let mut refs: Vec<&mut dyn SeedSource> =
            many.iter_mut().map(|s| s as &mut dyn SeedSource).collect();
        let mut out = [0xEEu8; 64];
        assert_eq!(
            EntropyAccumulator::collect_conditioned_seed(
                &mut refs,
                64_000,
                QuorumPolicy::default(),
                b"too-many",
                &mut out,
            ),
            Err(HealthError::TooManySources {
                count: 17,
                max: MAX_ACCUMULATOR_SOURCES,
            })
        );
        assert_eq!(out, [0u8; 64]);

        // min_healthy_sources == 0 -> InvalidConfig + zeroize
        let mut s0 = MockSeedSource::healthy("os", SourceKind::NonPhysical, 7_500, 0x22, 240_000);
        out.fill(0xEE);
        assert!(matches!(
            EntropyAccumulator::collect_conditioned_seed(
                &mut [&mut s0],
                64_000,
                QuorumPolicy {
                    min_healthy_sources: 0,
                    require_physical_source: false,
                },
                b"zero-quorum",
                &mut out,
            ),
            Err(HealthError::InvalidConfig(_))
        ));
        assert_eq!(out, [0u8; 64]);

        // PhysicalSourceRequired -> zeroizes conditioned_out
        out.fill(0xEE);
        assert_eq!(
            EntropyAccumulator::collect_conditioned_seed(
                &mut [&mut s0],
                240_000,
                QuorumPolicy {
                    min_healthy_sources: 1,
                    require_physical_source: true,
                },
                b"need-phys",
                &mut out,
            ),
            Err(HealthError::PhysicalSourceRequired)
        );
        assert_eq!(out, [0u8; 64]);

        // QuorumNotMet when second source is Quarantined -> zeroizes conditioned_out
        let mut s_dead = MockSeedSource::healthy("dead", SourceKind::Physical, 4_000, 0x00, 64_000);
        s_dead.state = HealthState::Quarantined(HealthFailureReason::RctPermanent);
        out.fill(0xEE);
        assert_eq!(
            EntropyAccumulator::collect_conditioned_seed(
                &mut [&mut s0, &mut s_dead],
                240_000,
                QuorumPolicy {
                    min_healthy_sources: 2,
                    require_physical_source: true,
                },
                b"quorum-fail",
                &mut out,
            ),
            Err(HealthError::QuorumNotMet {
                healthy_contributors: 1,
                min_required: 2,
            })
        );
        assert_eq!(out, [0u8; 64]);

        // Zero-credit auxiliary source (`h_mbit == 0`, `mbit == 0`):
        // Sampled exactly ONCE in round 0 (mixing its bytes into the transcript!) and skipped in
        // rounds >= 1 so collection terminates cleanly once positive-credit sources meet target.
        let mut aux_zero = MockSeedSource::healthy("aux-ts", SourceKind::NonPhysical, 0, 0x7A, 0);
        let mut phys = MockSeedSource::healthy("phys", SourceKind::Physical, 4_000, 0x33, 128_000);
        let mut cond = [0u8; 64];
        let credited = EntropyAccumulator::collect_conditioned_seed(
            &mut [&mut aux_zero, &mut phys],
            384_000,
            QuorumPolicy {
                min_healthy_sources: 2,
                require_physical_source: true,
            },
            b"zero-credit-aux",
            &mut cond,
        )
        .unwrap();
        assert_eq!(credited, 384_000);
        assert_eq!(
            aux_zero.pulls, 1,
            "0-credit source must be pulled only in round 0"
        );
        assert_eq!(
            phys.pulls, 3,
            "phys source pulled 3 rounds x 128,000 = 384,000 mbit"
        );

        // Verify exact byte-for-byte match against `encode_conditioner_preimage`
        let expected_block = CanonicalConditionerBlock {
            purpose_label: b"zero-credit-aux".to_vec(),
            frames: vec![
                CanonicalFrame {
                    source_index: 0,
                    kind: SourceKind::NonPhysical,
                    source_id: b"aux-ts".to_vec(),
                    raw_bytes: vec![0x7A; 32],
                },
                CanonicalFrame {
                    source_index: 1,
                    kind: SourceKind::Physical,
                    source_id: b"phys".to_vec(),
                    raw_bytes: vec![0x33; 32],
                },
                CanonicalFrame {
                    source_index: 1,
                    kind: SourceKind::Physical,
                    source_id: b"phys".to_vec(),
                    raw_bytes: vec![0x34; 32],
                },
                CanonicalFrame {
                    source_index: 1,
                    kind: SourceKind::Physical,
                    source_id: b"phys".to_vec(),
                    raw_bytes: vec![0x35; 32],
                },
            ],
            credited_mbit: 384_000,
            out_len: 64,
            counter_u32: 1,
        };
        assert_eq!(
            cond,
            Sha3_512::digest(&encode_conditioner_preimage(&expected_block))
        );

        // Mid-collection IntermittentFault restart:
        // Source 0 succeeds on pull 0 (`0x50`), then faults on pull 1 (`IntermittentFault`),
        // triggering `'restart`: partial transcript containing `0x50` is discarded & zeroized,
        // `ensure_healthy()` heals Source 0, and restart collects fresh batches `0x51` and `0x52`!
        let mut s_flaky =
            MockSeedSource::healthy("flaky", SourceKind::Physical, 4_000, 0x50, 200_000);
        s_flaky.fail_on_pull = Some((1, HealthError::IntermittentFault { source_id: "flaky" }));
        let mut restarted_out = [0u8; 96]; // 2 counter blocks (64 + 32)
        let restarted_credit = EntropyAccumulator::collect_conditioned_seed(
            &mut [&mut s_flaky],
            400_000,
            QuorumPolicy {
                min_healthy_sources: 1,
                require_physical_source: true,
            },
            b"mid-restart-proof",
            &mut restarted_out,
        )
        .unwrap();
        assert_eq!(restarted_credit, 400_000);
        assert_eq!(
            s_flaky.ensure_healthy_calls, 2,
            "initial ensure_healthy + 1 restart"
        );
        assert_eq!(
            s_flaky.pulls, 4,
            "pull 0 (ok), pull 1 (fault), pull 2 (ok), pull 3 (ok)"
        );

        let mut clean_frames = vec![
            CanonicalFrame {
                source_index: 0,
                kind: SourceKind::Physical,
                source_id: b"flaky".to_vec(),
                raw_bytes: vec![0x51; 32],
            },
            CanonicalFrame {
                source_index: 0,
                kind: SourceKind::Physical,
                source_id: b"flaky".to_vec(),
                raw_bytes: vec![0x52; 32],
            },
        ];
        let b1 = CanonicalConditionerBlock {
            purpose_label: b"mid-restart-proof".to_vec(),
            frames: clean_frames.clone(),
            credited_mbit: 400_000,
            out_len: 96,
            counter_u32: 1,
        };
        let b2 = CanonicalConditionerBlock {
            purpose_label: b"mid-restart-proof".to_vec(),
            frames: std::mem::take(&mut clean_frames),
            credited_mbit: 400_000,
            out_len: 96,
            counter_u32: 2,
        };
        let d1 = Sha3_512::digest(&encode_conditioner_preimage(&b1));
        let d2 = Sha3_512::digest(&encode_conditioner_preimage(&b2));
        assert_eq!(&restarted_out[..64], d1.as_slice());
        assert_eq!(&restarted_out[64..], &d2[..32]);

        // Zero-progress InsufficientEntropy when only 0-credit source is present -> zeroizes out
        let mut zero_only = MockSeedSource::healthy("zero", SourceKind::NonPhysical, 0, 0x99, 0);
        out.fill(0xEE);
        assert_eq!(
            EntropyAccumulator::collect_conditioned_seed(
                &mut [&mut zero_only],
                1_000,
                QuorumPolicy::default(),
                b"insufficient",
                &mut out,
            ),
            Err(HealthError::InsufficientEntropy {
                collected_mbit: 0,
                required_mbit: 1_000,
            })
        );
        assert_eq!(out, [0u8; 64]);
    }

    // 7D. Verify exact +64-bit conditioning margin constants & helper enforcement
    assert_eq!(XDRBG256_INIT_TARGET_MBIT, (320 + 64) * 1_000);
    assert_eq!(XDRBG256_RESEED_TARGET_MBIT, (256 + 64) * 1_000);
    assert_eq!(XDRBG512_INIT_TARGET_MBIT, (704 + 64) * 1_000);
    assert_eq!(XDRBG512_RESEED_TARGET_MBIT, (512 + 64) * 1_000);

    let mut s_short = MockSeedSource::healthy("short", SourceKind::Physical, 0, 0x44, 383_999);
    let mut d256 = Xdrbg256::new_unseeded();
    assert_eq!(
        instantiate_xdrbg256_from_sources(
            &mut d256,
            &mut [&mut s_short],
            QuorumPolicy::default(),
            b""
        ),
        Err(HealthError::InsufficientEntropy {
            collected_mbit: 383_999,
            required_mbit: XDRBG256_INIT_TARGET_MBIT,
        })
    );
    assert!(!d256.is_instantiated());

    let mut s_exact256 =
        MockSeedSource::healthy("ok256", SourceKind::Physical, 4_000, 0x45, 192_000);
    assert_eq!(
        instantiate_xdrbg256_from_sources(
            &mut d256,
            &mut [&mut s_exact256],
            QuorumPolicy::default(),
            b""
        ),
        Ok(XDRBG256_INIT_TARGET_MBIT)
    );
    assert!(d256.is_instantiated());
    assert_eq!(
        reseed_xdrbg256_from_sources(
            &mut d256,
            &mut [&mut s_exact256],
            QuorumPolicy::default(),
            b""
        ),
        Ok(384_000) // 2 batches x 192_000 >= 320_000
    );

    let mut d512 = Xdrbg512::new_unseeded();
    let mut s_exact512 =
        MockSeedSource::healthy("ok512", SourceKind::Physical, 4_000, 0x46, 256_000);
    assert_eq!(
        instantiate_xdrbg512_from_sources(
            &mut d512,
            &mut [&mut s_exact512],
            QuorumPolicy::default(),
            b""
        ),
        Ok(XDRBG512_INIT_TARGET_MBIT)
    );
    assert!(d512.is_instantiated());
    assert_eq!(
        reseed_xdrbg512_from_sources(
            &mut d512,
            &mut [&mut s_exact512],
            QuorumPolicy::default(),
            b""
        ),
        Ok(768_000) // 3 batches x 256_000 >= 576_000
    );
}
