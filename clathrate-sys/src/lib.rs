// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

//! `clathrate-sys`: Cross-platform OS entropy/timer hooks, page-guarded secret vaults
//! (`SecurePageBox`), monitored noise sources, and the experimental
//! [`ClathrateRbg256`] / [`ClathrateRbg512`] engines.
//! Trustworthy OS randomness is required. VM restore detection depends on
//! platform signals and has not been qualified on live hypervisors.

pub mod engine;
pub mod platform;
pub mod secure_page;
pub mod sources;

pub use clathrate_core as core;
pub use clathrate_core::{FallibleByteSource, QuorumPolicy, RbgRngExt};

pub use engine::{
    ClathrateRbg256, ClathrateRbg512, ClathrateRbgConfig, ClathrateRbgError, ClathrateRng,
    ClathrateRng256, ClathrateRng512, DEFAULT_RESEED_INTERVAL, GlobalClathrateRbg,
    GlobalClathrateRng, global_fill, global_fill_pr, global_fill_with_alpha, global_reseed,
};
pub use platform::{OsPlatform, PlatformHooks, SysError};
pub use secure_page::{
    InitError, LockPolicy, PageError, PageProtectionStatus, SecurePageBox, VaultedDrbg,
};
pub use sources::{CpuHwRngSource, CpuJitterSource, OsEntropySource};
