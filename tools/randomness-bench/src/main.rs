// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

use std::{error::Error, hint::black_box, process::Command, time::Instant};

use rand::Rng;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const SAMPLES: usize = 31;
const BATCH: usize = 10_000;
const SIZES: [usize; 2] = [64, 4096];
const CASES: [&str; 3] = ["clathrate", "rand-thread", "getrandom"];

fn timed_batch(bytes: &mut [u8], mut fill: impl FnMut(&mut [u8]) -> Result<()>) -> Result<f64> {
    fill(bytes)?;
    let start = Instant::now();
    for _ in 0..BATCH {
        fill(black_box(bytes))?;
        black_box(&*bytes);
    }
    Ok(start.elapsed().as_secs_f64() * 1e9 / BATCH as f64)
}

fn sample(case: &str, size: usize) -> Result<(u128, f64)> {
    let mut bytes = vec![0; size];
    let start = Instant::now();
    match case {
        "clathrate" => {
            clathrate_rng::fill(black_box(&mut bytes))?;
            let cold = start.elapsed().as_nanos();
            let steady = timed_batch(&mut bytes, |bytes| Ok(clathrate_rng::fill(bytes)?))?;
            Ok((cold, steady))
        }
        "rand-thread" => {
            let mut rng = rand::rng();
            rng.fill_bytes(black_box(&mut bytes));
            let cold = start.elapsed().as_nanos();
            let steady = timed_batch(&mut bytes, |bytes| {
                rng.fill_bytes(bytes);
                Ok(())
            })?;
            Ok((cold, steady))
        }
        "getrandom" => {
            getrandom::fill(black_box(&mut bytes))?;
            let cold = start.elapsed().as_nanos();
            let steady = timed_batch(&mut bytes, |bytes| Ok(getrandom::fill(bytes)?))?;
            Ok((cold, steady))
        }
        _ => Err(format!("unknown benchmark case: {case}").into()),
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [case, size] = &args[..] {
        let size = size.parse()?;
        if !SIZES.contains(&size) {
            return Err(format!("unsupported request size: {size}").into());
        }
        let (cold, steady) = sample(case, size)?;
        println!("{cold} {steady}");
        return Ok(());
    }
    if !args.is_empty() {
        return Err("run with no arguments to compare all cases".into());
    }

    let executable = std::env::current_exe()?;
    println!("| Bytes | API | First request median (ns) | Steady median (ns/op) |");
    println!("| ---: | --- | ---: | ---: |");
    for size in SIZES {
        let mut cold = [[0_u128; SAMPLES]; CASES.len()];
        let mut steady = [[0_f64; SAMPLES]; CASES.len()];
        let size_arg = size.to_string();
        for round in 0..SAMPLES {
            for offset in 0..CASES.len() {
                let index = (round + offset) % CASES.len();
                let case = CASES[index];
                let output = Command::new(&executable).args([case, &size_arg]).output()?;
                if !output.status.success() {
                    return Err(format!(
                        "{case}/{size} failed ({}): {}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr).trim()
                    )
                    .into());
                }
                let text = std::str::from_utf8(&output.stdout)?;
                let Some((cold_ns, steady_ns)) = text.trim().split_once(' ') else {
                    return Err(format!("unexpected output for {case}/{size}: {text:?}").into());
                };
                cold[index][round] = cold_ns.parse()?;
                steady[index][round] = steady_ns.parse()?;
            }
        }
        for (index, case) in CASES.iter().enumerate() {
            cold[index].sort_unstable();
            steady[index].sort_unstable_by(f64::total_cmp);
            println!(
                "| {size} | {case} | {} | {:.1} |",
                cold[index][SAMPLES / 2],
                steady[index][SAMPLES / 2]
            );
        }
    }
    Ok(())
}
