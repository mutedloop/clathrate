// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

use zeroize::Zeroize;

use crate::XdrbgCore;

/// Fallible raw-byte source backing [`RbgRngExt`]'s typed number, unbiased range,
/// and Fisher-Yates shuffle methods in `#![no_std]` environments without floating point.
pub trait FallibleByteSource {
    type Error;

    fn try_fill_rng_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error>;
}

impl<
    const RATE: usize,
    const STATE_LEN: usize,
    const MAX_CHUNK: usize,
    const MIN_INIT_SEED: usize,
    const MIN_RESEED: usize,
> FallibleByteSource for XdrbgCore<RATE, STATE_LEN, MAX_CHUNK, MIN_INIT_SEED, MIN_RESEED>
{
    type Error = crate::XdrbgError;

    #[inline]
    fn try_fill_rng_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.generate(dest, &[])
    }
}

/// Modulo-bias-free Lemire sampling in `[0, upper_bound)` using a caller-supplied word source.
///
/// Returns `Ok(0)` immediately without consuming randomness when `upper_bound < 2`
/// (matching OpenBSD `arc4random_uniform(3)` semantics).
#[inline]
pub fn sample_uniform_u32<E>(
    upper_bound: u32,
    mut next_word: impl FnMut() -> Result<u32, E>,
) -> Result<u32, E> {
    if upper_bound < 2 {
        return Ok(0);
    }
    let s = upper_bound as u64;
    let mut x = next_word()?;
    let mut m = (x as u64) * s;
    let mut l = m as u32;
    if (l as u64) < s {
        let threshold = upper_bound.wrapping_neg() % upper_bound;
        while l < threshold {
            x = next_word()?;
            m = (x as u64) * s;
            l = m as u32;
        }
    }
    x.zeroize();
    l.zeroize();
    let out = (m >> 32) as u32;
    m.zeroize();
    Ok(out)
}

/// Modulo-bias-free 64-bit Lemire sampling in `[0, upper_bound)` using `u128` widening multiply.
///
/// Returns `Ok(0)` immediately without consuming randomness when `upper_bound < 2`
/// (matching OpenBSD `arc4random_uniform(3)` semantics).
#[inline]
pub fn sample_uniform_u64<E>(
    upper_bound: u64,
    mut next_word: impl FnMut() -> Result<u64, E>,
) -> Result<u64, E> {
    if upper_bound < 2 {
        return Ok(0);
    }
    let s = upper_bound as u128;
    let mut x = next_word()?;
    let mut m = (x as u128) * s;
    let mut l = m as u64;
    if (l as u128) < s {
        let threshold = upper_bound.wrapping_neg() % upper_bound;
        while l < threshold {
            x = next_word()?;
            m = (x as u128) * s;
            l = m as u64;
        }
    }
    x.zeroize();
    l.zeroize();
    let out = (m >> 64) as u64;
    m.zeroize();
    Ok(out)
}

/// Zero-dependency, `#![no_std]`, floating-point-free RNG convenience methods layered
/// on top of any [`FallibleByteSource`].
pub trait RbgRngExt: FallibleByteSource {
    #[inline]
    fn try_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_rng_bytes(&mut buf)?;
        let val = u32::from_le_bytes(buf);
        buf.zeroize();
        Ok(val)
    }

    #[inline]
    fn try_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_rng_bytes(&mut buf)?;
        let val = u64::from_le_bytes(buf);
        buf.zeroize();
        Ok(val)
    }

    #[inline]
    fn try_u128(&mut self) -> Result<u128, Self::Error> {
        let mut buf = [0u8; 16];
        self.try_fill_rng_bytes(&mut buf)?;
        let val = u128::from_le_bytes(buf);
        buf.zeroize();
        Ok(val)
    }

    #[inline]
    fn try_usize(&mut self) -> Result<usize, Self::Error> {
        let mut buf = [0u8; core::mem::size_of::<usize>()];
        self.try_fill_rng_bytes(&mut buf)?;
        let val = usize::from_le_bytes(buf);
        buf.zeroize();
        Ok(val)
    }

    #[inline]
    fn try_bool(&mut self) -> Result<bool, Self::Error> {
        let mut byte = [0u8; 1];
        self.try_fill_rng_bytes(&mut byte)?;
        let bit = (byte[0] & 1) != 0;
        byte.zeroize();
        Ok(bit)
    }

    /// Uniform integer in `[0, upper_bound)` with zero modulo bias (`Ok(0)` if `upper_bound < 2`).
    #[inline]
    fn try_uniform_u32(&mut self, upper_bound: u32) -> Result<u32, Self::Error> {
        sample_uniform_u32(upper_bound, || self.try_u32())
    }

    /// Uniform integer in `[0, upper_bound)` with zero modulo bias (`Ok(0)` if `upper_bound < 2`).
    #[inline]
    fn try_uniform_u64(&mut self, upper_bound: u64) -> Result<u64, Self::Error> {
        sample_uniform_u64(upper_bound, || self.try_u64())
    }

    /// Uniform `usize` in `[0, upper_bound)` with zero modulo bias (`Ok(0)` if `upper_bound < 2`).
    #[inline]
    fn try_uniform_usize(&mut self, upper_bound: usize) -> Result<usize, Self::Error> {
        if core::mem::size_of::<usize>() <= 4 {
            self.try_uniform_u32(upper_bound as u32).map(|v| v as usize)
        } else {
            self.try_uniform_u64(upper_bound as u64).map(|v| v as usize)
        }
    }

    /// Unbiased in-place Fisher-Yates shuffle of `slice`.
    fn try_shuffle<T>(&mut self, slice: &mut [T]) -> Result<(), Self::Error> {
        for i in (1..slice.len()).rev() {
            let j = self.try_uniform_usize(i + 1)?;
            slice.swap(i, j);
        }
        Ok(())
    }
}

impl<R: FallibleByteSource + ?Sized> RbgRngExt for R {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Xdrbg256;

    #[test]
    fn lemire_uniform_bounds_and_rejection_loop() {
        let mut drbg = Xdrbg256::new_unseeded();
        drbg.instantiate(&[0x77u8; 48], b"rng-ext").unwrap();

        // Degenerate bounds 0 and 1 return 0 without advancing state
        let calls_before = drbg.calls_since_seed();
        assert_eq!(drbg.try_uniform_u32(0).unwrap(), 0);
        assert_eq!(drbg.try_uniform_u32(1).unwrap(), 0);
        assert_eq!(drbg.try_uniform_u64(0).unwrap(), 0);
        assert_eq!(drbg.try_uniform_u64(1).unwrap(), 0);
        assert_eq!(drbg.calls_since_seed(), calls_before);

        // Non-power-of-two bounds stay strictly < upper_bound
        for _ in 0..256 {
            let v32 = drbg.try_uniform_u32(3).unwrap();
            assert!(v32 < 3);
            let v64 = drbg.try_uniform_u64(1_000_003).unwrap();
            assert!(v64 < 1_000_003);
        }

        // Deterministically exercise the Lemire slow-path rejection loop:
        // For s = 3 (u32), threshold = (-3u32) % 3 == (2^32 - 3) % 3 == 1.
        // x = 0 yields m = 0, l = 0 < threshold (1) -> rejected!
        // Next x = u32::MAX yields m = (2^32 - 1) * 3 -> l >= 1 -> accepted, out == 2.
        let seq = [0u32, u32::MAX];
        let mut idx = 0usize;
        let sampled = sample_uniform_u32::<()>(3, || {
            let v = seq[idx];
            idx += 1;
            Ok(v)
        })
        .unwrap();
        assert_eq!(idx, 2);
        assert_eq!(sampled, 2);

        // Shuffle permutes elements while preserving multiset
        let mut deck = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        drbg.try_shuffle(&mut deck).unwrap();
        assert_ne!(
            deck,
            [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
        deck.sort_unstable();
        assert_eq!(
            deck,
            [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
    }
}
