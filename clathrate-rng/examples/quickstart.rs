// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

fn main() -> Result<(), clathrate_rng::Error> {
    let bytes = clathrate_rng::random_bytes::<32>()?;
    let roll = clathrate_rng::range(1..=6)?;

    println!("Generated {} bytes; rolled {roll}.", bytes.len());
    Ok(())
}
