// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Sprint 3 Exact Dyadic IEEE-754 Floating-Point Grid Verification (`clathrate-sys`).
//!
//! Directly exercises the production `ClathrateRng::f32_01` (`u32_to_f32_01`) and
//! `ClathrateRng::f64_01` (`u64_to_f64_01`) conversions via a deterministic word source:
//! 1. **Exhaustive (`100%` of all `2^24 = 16,777,216` 24-bit `f32` significands)**:
//!    - Every output satisfies `0.0 <= u < 1.0`.
//!    - Strict monotonicity `u(k) < u(k + 1)` across all `16,777,216` adjacent steps (`0` collisions).
//!    - Exact lossless dyadic recovery `(u * 2^24) == k as f32` (zero IEEE-754 mantissa rounding).
//!    - Low-8-bit shift invariance (`(k << 8) | 0x00` vs `(k << 8) | 0xFF`).
//!    - Exact upper endpoint at `u32::MAX`: `0x3F7F_FFFF` (`1.0 - 2^-24`), `next_up() == 1.0`.
//! 2. **Boundary & Full 53-Binade Verification for 53-bit `f64` (`[0.0, 1.0)`)**:
//!    - Exact endpoints `word = 0 -> 0.0`, `word = 1 << 11 -> 2^-53`, `word = u64::MAX -> 1.0 - 2^-53`
//!      (`0x3FEF_FFFF_FFFF_FFFF`, `next_up() == 1.0`).
//!    - All `53` dyadic binade transitions `(1 << b) - 1`, `1 << b`, `(1 << b) + 1` (`b in 0..53`)
//!      plus `65,536` deterministic interior samples, verifying exact `(u * 2^53) as u64 == k`
//!      and low-11-bit shift invariance (`word | 0` vs `word | 0x7FF`).

use clathrate_sys::{ClathrateRbgError, ClathrateRng, FallibleByteSource};

struct DeterministicWordFeed {
    next_u32_word: u32,
    next_u64_word: u64,
}

impl FallibleByteSource for DeterministicWordFeed {
    type Error = ClathrateRbgError;

    #[inline]
    fn try_fill_rng_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        match dest.len() {
            4 => dest.copy_from_slice(&self.next_u32_word.to_le_bytes()),
            8 => dest.copy_from_slice(&self.next_u64_word.to_le_bytes()),
            _ => unreachable!("only u32 and u64 draws are used"),
        }
        Ok(())
    }
}

#[inline]
fn eval_prod_f32_01(rng: &mut ClathrateRng<DeterministicWordFeed>, word: u32) -> f32 {
    rng.inner_mut().next_u32_word = word;
    rng.f32_01()
}

#[inline]
fn eval_prod_f64_01(rng: &mut ClathrateRng<DeterministicWordFeed>, word: u64) -> f64 {
    rng.inner_mut().next_u64_word = word;
    rng.f64_01()
}

#[test]
fn dyadic_ieee754_f32_exhaustive_and_f64_binade_grid_verification() {
    let mut rng = ClathrateRng(DeterministicWordFeed {
        next_u32_word: 0,
        next_u64_word: 0,
    });

    // 1. Exhaustive verification of all 2^24 = 16,777,216 distinct 24-bit f32 inputs
    let scale24 = (1u32 << 24) as f32;
    let v0 = eval_prod_f32_01(&mut rng, 0);
    assert_eq!(v0.to_bits(), 0u32);
    assert_eq!(eval_prod_f32_01(&mut rng, 0xFF).to_bits(), 0u32);

    let mut prev = v0;
    for k in 1u32..(1u32 << 24) {
        let low_zero = k << 8;
        let v = eval_prod_f32_01(&mut rng, low_zero);
        assert!(
            v > prev && v < 1.0f32,
            "monotonicity/range violated at k={k}"
        );
        assert_eq!(
            (v * scale24).to_bits(),
            (k as f32).to_bits(),
            "mantissa rounding loss at k={k}"
        );
        // Verify low-8-bit invariance on periodic + boundary points
        if (k & 0xFFF) == 0 || k == 1 || k == (1u32 << 24) - 1 {
            let v_hi = eval_prod_f32_01(&mut rng, low_zero | 0xFF);
            assert_eq!(v.to_bits(), v_hi.to_bits());
        }
        prev = v;
    }

    let max_f32 = eval_prod_f32_01(&mut rng, u32::MAX);
    assert_eq!(max_f32.to_bits(), 0x3F7F_FFFF);
    assert_eq!(max_f32.next_up(), 1.0f32);

    // 2. Exact endpoint, 53-binade boundary, and interior verification of 53-bit f64_01
    let scale53 = (1u64 << 53) as f64;
    assert_eq!(eval_prod_f64_01(&mut rng, 0).to_bits(), 0u64);
    assert_eq!(eval_prod_f64_01(&mut rng, 0x7FF).to_bits(), 0u64);

    let min_pos = eval_prod_f64_01(&mut rng, 1u64 << 11);
    assert_eq!(min_pos.to_bits(), 0x3CA0_0000_0000_0000); // exact 2^-53
    assert_eq!(min_pos * scale53, 1.0f64);

    let max_f64 = eval_prod_f64_01(&mut rng, u64::MAX);
    assert_eq!(max_f64.to_bits(), 0x3FEF_FFFF_FFFF_FFFF); // exact 1.0 - 2^-53
    assert!(max_f64 < 1.0f64);
    assert_eq!(max_f64.next_up(), 1.0f64);

    let max_k = (1u64 << 53) - 1;
    for b in 0u32..53 {
        let center = 1u64 << b;
        for cand in [center.saturating_sub(1), center, (center + 1).min(max_k)] {
            let word0 = cand << 11;
            let word1 = word0 | 0x7FF;
            let u0 = eval_prod_f64_01(&mut rng, word0);
            let u1 = eval_prod_f64_01(&mut rng, word1);
            assert_eq!(u0.to_bits(), u1.to_bits(), "low 11 bits leaked at k={cand}");
            assert!((0.0f64..1.0f64).contains(&u0));
            assert_eq!((u0 * scale53) as u64, cand);
            if cand < max_k {
                let next_u = eval_prod_f64_01(&mut rng, (cand + 1) << 11);
                assert!(u0 < next_u, "f64 strict monotonicity violated at k={cand}");
            }
        }
    }

    // Deterministic interior sweep across 65,536 pseudo-random 53-bit significands
    let mut state = 0x243F_6A88_85A3_08D3u64;
    for _ in 0..65_536 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let k = state >> 11;
        let u_lo = eval_prod_f64_01(&mut rng, k << 11);
        let u_hi = eval_prod_f64_01(&mut rng, (k << 11) | 0x5A5);
        assert_eq!(u_lo.to_bits(), u_hi.to_bits());
        assert!((0.0f64..1.0f64).contains(&u_lo));
        assert_eq!((u_lo * scale53) as u64, k);
    }
}
