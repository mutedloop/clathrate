// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

//! Fallible random bytes and integer sampling using Clathrate's shared system generator.
//!
//! **Experimental. Not recommended for production cryptography.** The generator relies
//! on a trustworthy OS. See the [security limits] for what Clathrate does not guarantee.
//!
//! [security limits]: https://github.com/mutedloop/clathrate/blob/main/docs/security.md

#![forbid(unsafe_code)]

use std::{fmt, ops::RangeInclusive};

use clathrate_sys::{ClathrateRbgError, GlobalClathrateRbg, RbgRngExt, global_fill};

/// A failed random request.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The underlying generator could not fulfill the request.
    Generator(ClathrateRbgError),
    /// The inclusive range is reversed or exhausted.
    EmptyRange,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Generator(error) => error.fmt(f),
            Self::EmptyRange => f.write_str("cannot sample from an empty range"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Generator(error) => Some(error),
            Self::EmptyRange => None,
        }
    }
}

/// Fills a caller-provided buffer using the shared generator.
///
/// If this returns an error, discard the entire buffer, even if it looks unchanged.
pub fn fill(bytes: &mut [u8]) -> Result<(), Error> {
    global_fill(bytes).map_err(Error::Generator)
}

/// Returns an array of `N` random bytes. On error, no array is returned.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    fill(&mut bytes)?;
    Ok(bytes)
}

/// Samples uniformly from an inclusive `u64` range.
///
/// Returns [`Error::EmptyRange`] for a reversed or exhausted range.
/// A singleton returns its only value without using the generator.
pub fn range(bounds: RangeInclusive<u64>) -> Result<u64, Error> {
    if bounds.is_empty() {
        return Err(Error::EmptyRange);
    }

    let (start, end) = bounds.into_inner();
    match (end - start).checked_add(1) {
        Some(width) => GlobalClathrateRbg
            .try_uniform_u64(width)
            .map(|offset| start + offset),
        None => GlobalClathrateRbg.try_u64(),
    }
    .map_err(Error::Generator)
}

#[cfg(test)]
mod tests {
    use super::{Error, range};

    #[test]
    fn samples_nonzero_ranges_up_to_u64_max() -> Result<(), Error> {
        for bounds in [1..=6, u64::MAX - 1..=u64::MAX, 0..=u64::MAX] {
            for _ in 0..32 {
                assert!(bounds.contains(&range(bounds.clone())?));
            }
        }
        Ok(())
    }

    #[test]
    fn distinguishes_singletons_from_empty_ranges() {
        assert_eq!(range(u64::MAX..=u64::MAX), Ok(u64::MAX));
        assert_eq!(
            range(std::ops::RangeInclusive::new(6, 1)),
            Err(Error::EmptyRange)
        );
        let mut exhausted = 1..=1;
        assert_eq!(exhausted.next(), Some(1));
        assert_eq!(range(exhausted), Err(Error::EmptyRange));
    }
}
