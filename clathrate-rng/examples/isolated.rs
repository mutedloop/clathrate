// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

use clathrate_sys::{ClathrateRbg256, ClathrateRbgConfig, ClathrateRbgError};

fn main() -> Result<(), ClathrateRbgError> {
    let mut generator = ClathrateRbg256::new(ClathrateRbgConfig::default())?;
    let mut bytes = [0; 32];
    generator.generate_pr(&mut bytes, b"example/request")?;
    println!("Generated {} bytes after a reseed.", bytes.len());
    Ok(())
}
