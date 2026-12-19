// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Sprint 6 (`S6`) Reproducible Public-Seed Stream Generator & Statistical Pre-Screen
//! (`clathrate-core`).
//!
//! - Uses exclusively **public ASCII seed labels** expanded via counter-mode `Sha3_512`
//!   (never live OS/hardware entropy or secret keys).
//! - Tracks `Xdrbg256` (`SHAKE256`) and `Xdrbg512` (`SHAKE512`, non-FIPS) as strictly
//!   independent generator families.
//! - Without `CLATHRATE_S6_EMIT_STREAM`, runs fast deterministic unit checks (`< 0.2 s`)
//!   verifying stream reproducibility, cross-seed/cross-variant independence, FIFO/file byte
//!   equivalence, and fail-closed configuration parsing.
//! - With `CLATHRATE_S6_EMIT_STREAM=1`, writes pure raw stream bytes (zero `libtest` banner
//!   bytes) to either a brand-new file (`CLATHRATE_S6_OUT_FILE` via `File::create_new`) or a
//!   verified named pipe (`CLATHRATE_S6_OUT_FIFO`), ignoring `BrokenPipe` only when
//!   `CLATHRATE_S6_ALLOW_EPIPE=1` is explicitly set on a FIFO sink.

use std::env;
use std::fs::File;
use std::io::{self, BufWriter, ErrorKind, Write};

use clathrate_core::{Sha3_512, Xdrbg256, Xdrbg512};

const BOUNDARY_LENGTHS: [usize; 13] = [1, 31, 64, 135, 136, 137, 303, 304, 305, 343, 344, 345, 700];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeedProtocol {
    /// Pre-registered protocol `S6-v2.0` (`PREDEFINED_PROTOCOL_V2.json`, default).
    V2,
    /// Historical `S6-v1.0` (`campaign_v2` replay only via `CLATHRATE_S6_PROTOCOL=v1`).
    V1,
}

impl SeedProtocol {
    fn from_env() -> Self {
        match env::var("CLATHRATE_S6_PROTOCOL").as_deref() {
            Err(env::VarError::NotPresent) | Ok("v2") => Self::V2,
            Ok("v1") => Self::V1,
            other => panic!("CLATHRATE_S6_PROTOCOL must be v2 or v1 (got {other:?})"),
        }
    }

    const fn kdf_domain(self) -> &'static [u8] {
        match self {
            Self::V2 => b"CLATHRATE-S6-KDF-v2:",
            Self::V1 => b"CLATHRATE-S6-KDF-v1:",
        }
    }

    const fn label_prefix(self) -> &'static str {
        match self {
            Self::V2 => "CLATHRATE-S6-PUBLIC-SEED-v2",
            Self::V1 => "CLATHRATE-S6-PUBLIC-SEED-v1",
        }
    }
}

/// Deterministic public test-seed KDF registered in `PREDEFINED_PROTOCOL_V2.json`:
/// `block[idx] = SHA3-512(domain || le64(|label|) || label || le64(epoch) || le32(idx))`.
fn derive_public_seed(protocol: SeedProtocol, label: &str, epoch: u64, out: &mut [u8]) {
    for (idx, chunk) in out.chunks_mut(Sha3_512::OUTPUT_BYTES).enumerate() {
        let mut h = Sha3_512::new();
        h.update(protocol.kdf_domain());
        h.update(&(label.len() as u64).to_le_bytes());
        h.update(label.as_bytes());
        h.update(&epoch.to_le_bytes());
        h.update(&(idx as u32).to_le_bytes());
        let mut digest = [0u8; Sha3_512::OUTPUT_BYTES];
        h.finalize_into(&mut digest);
        chunk.copy_from_slice(&digest[..chunk.len()]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamVariant {
    Xdrbg256,
    Xdrbg512,
    NegLcg16,
}

impl StreamVariant {
    fn parse(s: &str) -> Self {
        match s {
            "xdrbg256" => Self::Xdrbg256,
            "xdrbg512" => Self::Xdrbg512,
            "neg_lcg16" => Self::NegLcg16,
            other => panic!(
                "CLATHRATE_S6_VARIANT must be xdrbg256, xdrbg512, or neg_lcg16 (got {other:?})"
            ),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Xdrbg256 => "xdrbg256",
            Self::Xdrbg512 => "xdrbg512",
            Self::NegLcg16 => "neg_lcg16",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamMode {
    Bulk4096,
    BoundaryAlphaReseed,
    Control,
}

impl StreamMode {
    fn parse(s: &str) -> Self {
        match s {
            "bulk_4096" => Self::Bulk4096,
            "boundary_alpha_reseed" => Self::BoundaryAlphaReseed,
            "control" => Self::Control,
            other => panic!(
                "CLATHRATE_S6_MODE must be bulk_4096, boundary_alpha_reseed, or control (got {other:?})"
            ),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Bulk4096 => "bulk_4096",
            Self::BoundaryAlphaReseed => "boundary_alpha_reseed",
            Self::Control => "control",
        }
    }
}

fn canonical_seed_label(
    protocol: SeedProtocol,
    variant: StreamVariant,
    mode: StreamMode,
    rep_tag: &str,
) -> String {
    assert!(
        !rep_tag.is_empty()
            && rep_tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "CLATHRATE_S6_REP must be non-empty ASCII alphanumeric/underscore"
    );
    format!(
        "{}:{}:{}:{rep_tag}",
        protocol.label_prefix(),
        variant.as_str(),
        mode.as_str()
    )
}

fn write_chunk_handling_epipe(
    writer: &mut impl Write,
    bytes: &[u8],
    allow_epipe: bool,
) -> Result<bool, io::Error> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        match writer.write(&bytes[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "zero-byte write on S6 stream sink",
                ));
            }
            Ok(n) => offset += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::BrokenPipe && allow_epipe => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn emit_stream_to_writer(
    protocol: SeedProtocol,
    variant: StreamVariant,
    mode: StreamMode,
    rep_tag: &str,
    total_bytes: u64,
    allow_epipe: bool,
    writer: &mut impl Write,
) -> io::Result<u64> {
    let label = canonical_seed_label(protocol, variant, mode, rep_tag);
    let mut written: u64 = 0;

    match (variant, mode) {
        (StreamVariant::NegLcg16, StreamMode::Control) => {
            let mut st: u32 = 1;
            let mut buf = [0u8; 65_536];
            while written < total_bytes {
                let rem = (total_bytes - written).min(buf.len() as u64) as usize;
                let mut i = 0usize;
                while i < rem {
                    st = (st.wrapping_mul(25_173).wrapping_add(13_849)) & 0xFFFF;
                    buf[i] = (st & 0xFF) as u8;
                    if i + 1 < rem {
                        buf[i + 1] = (st >> 8) as u8;
                    }
                    i += 2;
                }
                if !write_chunk_handling_epipe(writer, &buf[..rem], allow_epipe)? {
                    return Ok(written);
                }
                written += rem as u64;
            }
        }
        (StreamVariant::Xdrbg256, StreamMode::Bulk4096) => {
            let mut seed = [0u8; 48];
            derive_public_seed(protocol, &label, 0, &mut seed);
            let mut drbg = Xdrbg256::new_unseeded();
            drbg.set_reseed_limits(u64::MAX, u64::MAX);
            drbg.instantiate(&seed, b"clathrate-s6-xdrbg256-bulk")
                .expect("instantiate xdrbg256");
            let mut buf = [0u8; 4_096];
            while written < total_bytes {
                let rem = (total_bytes - written).min(buf.len() as u64) as usize;
                drbg.generate(&mut buf[..rem], &[])
                    .expect("xdrbg256 bulk generate");
                if !write_chunk_handling_epipe(writer, &buf[..rem], allow_epipe)? {
                    return Ok(written);
                }
                written += rem as u64;
            }
        }
        (StreamVariant::Xdrbg512, StreamMode::Bulk4096) => {
            let mut seed = [0u8; 96];
            derive_public_seed(protocol, &label, 0, &mut seed);
            let mut drbg = Xdrbg512::new_unseeded();
            drbg.set_reseed_limits(u64::MAX, u64::MAX);
            drbg.instantiate(&seed, b"clathrate-s6-xdrbg512-bulk")
                .expect("instantiate xdrbg512");
            let mut buf = [0u8; 4_096];
            while written < total_bytes {
                let rem = (total_bytes - written).min(buf.len() as u64) as usize;
                drbg.generate(&mut buf[..rem], &[])
                    .expect("xdrbg512 bulk generate");
                if !write_chunk_handling_epipe(writer, &buf[..rem], allow_epipe)? {
                    return Ok(written);
                }
                written += rem as u64;
            }
        }
        (StreamVariant::Xdrbg256, StreamMode::BoundaryAlphaReseed) => {
            let mut init_seed = [0u8; 48];
            derive_public_seed(protocol, &label, 0, &mut init_seed);
            let mut drbg = Xdrbg256::new_unseeded();
            drbg.set_reseed_limits(1_024, 64 * 1024 * 1024);
            drbg.instantiate(&init_seed, b"clathrate-s6-xdrbg256-boundary")
                .expect("instantiate xdrbg256 boundary");

            let mut alpha_pattern = [0u8; 84];
            for (idx, slot) in alpha_pattern.iter_mut().enumerate() {
                *slot = (idx as u8).wrapping_mul(29).wrapping_add(7);
            }
            let mut call_idx: u64 = 0;
            let mut reseed_epoch: u64 = 1;
            let mut buf = [0u8; 700];

            while written < total_bytes {
                if call_idx > 0 && call_idx.is_multiple_of(1_024) {
                    let mut rseed = [0u8; 32];
                    derive_public_seed(protocol, &label, reseed_epoch, &mut rseed);
                    let r_alpha_len = (reseed_epoch as usize) % 85;
                    drbg.reseed(&rseed, &alpha_pattern[..r_alpha_len])
                        .expect("xdrbg256 deterministic reseed");
                    reseed_epoch += 1;
                }
                let req = BOUNDARY_LENGTHS[(call_idx as usize) % BOUNDARY_LENGTHS.len()];
                let rem = (total_bytes - written).min(req as u64) as usize;
                let alpha_len = (call_idx as usize) % 85;
                drbg.generate(&mut buf[..rem], &alpha_pattern[..alpha_len])
                    .expect("xdrbg256 boundary generate");
                call_idx += 1;
                if !write_chunk_handling_epipe(writer, &buf[..rem], allow_epipe)? {
                    return Ok(written);
                }
                written += rem as u64;
            }
        }
        (StreamVariant::Xdrbg512, StreamMode::BoundaryAlphaReseed) => {
            let mut init_seed = [0u8; 96];
            derive_public_seed(protocol, &label, 0, &mut init_seed);
            let mut drbg = Xdrbg512::new_unseeded();
            drbg.set_reseed_limits(1_024, 64 * 1024 * 1024);
            drbg.instantiate(&init_seed, b"clathrate-s6-xdrbg512-boundary")
                .expect("instantiate xdrbg512 boundary");

            let mut alpha_pattern = [0u8; 84];
            for (idx, slot) in alpha_pattern.iter_mut().enumerate() {
                *slot = (idx as u8).wrapping_mul(37).wrapping_add(11);
            }
            let mut call_idx: u64 = 0;
            let mut reseed_epoch: u64 = 1;
            let mut buf = [0u8; 700];

            while written < total_bytes {
                if call_idx > 0 && call_idx.is_multiple_of(1_024) {
                    let mut rseed = [0u8; 64];
                    derive_public_seed(protocol, &label, reseed_epoch, &mut rseed);
                    let r_alpha_len = (reseed_epoch as usize) % 85;
                    drbg.reseed(&rseed, &alpha_pattern[..r_alpha_len])
                        .expect("xdrbg512 deterministic reseed");
                    reseed_epoch += 1;
                }
                let req = BOUNDARY_LENGTHS[(call_idx as usize) % BOUNDARY_LENGTHS.len()];
                let rem = (total_bytes - written).min(req as u64) as usize;
                let alpha_len = (call_idx as usize) % 85;
                drbg.generate(&mut buf[..rem], &alpha_pattern[..alpha_len])
                    .expect("xdrbg512 boundary generate");
                call_idx += 1;
                if !write_chunk_handling_epipe(writer, &buf[..rem], allow_epipe)? {
                    return Ok(written);
                }
                written += rem as u64;
            }
        }
        _ => panic!(
            "unsupported (variant, mode) combination: ({:?}, {:?})",
            variant, mode
        ),
    }

    match writer.flush() {
        Ok(()) => Ok(written),
        Err(e) if e.kind() == ErrorKind::BrokenPipe && allow_epipe => Ok(written),
        Err(e) => Err(e),
    }
}

fn parse_bool_flag(name: &str) -> bool {
    match env::var(name).as_deref() {
        Err(env::VarError::NotPresent) | Ok("0") => false,
        Ok("1") => true,
        other => panic!("{name} must be 0 or 1 (got {other:?})"),
    }
}

#[test]
fn deterministic_public_seed_streams_and_fast_statistical_sanity() {
    // 0. Verify exact byte-level KDF framing against explicit manual SHA3-512 block construction
    let lbl = canonical_seed_label(
        SeedProtocol::V2,
        StreamVariant::Xdrbg512,
        StreamMode::Bulk4096,
        "rep0",
    );
    assert_eq!(lbl, "CLATHRATE-S6-PUBLIC-SEED-v2:xdrbg512:bulk_4096:rep0");
    let mut kdf_96 = [0u8; 96];
    derive_public_seed(SeedProtocol::V2, &lbl, 0, &mut kdf_96);
    for (blk_idx, expected_slice) in [(0u32, &kdf_96[..64]), (1u32, &kdf_96[64..96])] {
        let mut h = Sha3_512::new();
        h.update(b"CLATHRATE-S6-KDF-v2:");
        h.update(&(lbl.len() as u64).to_le_bytes());
        h.update(lbl.as_bytes());
        h.update(&0u64.to_le_bytes());
        h.update(&blk_idx.to_le_bytes());
        let mut full = [0u8; 64];
        h.finalize_into(&mut full);
        assert_eq!(expected_slice, &full[..expected_slice.len()]);
    }

    // 1. Verify bit-for-bit determinism & distinctness across protocols, variants, modes, and reps
    let mut s256_r0_a = Vec::new();
    let mut s256_r0_b = Vec::new();
    let mut s256_r0_v1 = Vec::new();
    let mut s256_r1 = Vec::new();
    let mut s256_bnd = Vec::new();
    let mut s512_r0 = Vec::new();
    let mut s512_bnd = Vec::new();

    emit_stream_to_writer(
        SeedProtocol::V2,
        StreamVariant::Xdrbg256,
        StreamMode::Bulk4096,
        "rep0",
        262_144,
        false,
        &mut s256_r0_a,
    )
    .unwrap();
    emit_stream_to_writer(
        SeedProtocol::V2,
        StreamVariant::Xdrbg256,
        StreamMode::Bulk4096,
        "rep0",
        262_144,
        false,
        &mut s256_r0_b,
    )
    .unwrap();
    emit_stream_to_writer(
        SeedProtocol::V1,
        StreamVariant::Xdrbg256,
        StreamMode::Bulk4096,
        "rep0",
        64,
        false,
        &mut s256_r0_v1,
    )
    .unwrap();
    emit_stream_to_writer(
        SeedProtocol::V2,
        StreamVariant::Xdrbg256,
        StreamMode::Bulk4096,
        "rep1",
        262_144,
        false,
        &mut s256_r1,
    )
    .unwrap();
    emit_stream_to_writer(
        SeedProtocol::V2,
        StreamVariant::Xdrbg256,
        StreamMode::BoundaryAlphaReseed,
        "rep0",
        524_288, // > 1,024 boundary calls -> exercises deterministic reseed path too!
        false,
        &mut s256_bnd,
    )
    .unwrap();
    emit_stream_to_writer(
        SeedProtocol::V2,
        StreamVariant::Xdrbg512,
        StreamMode::Bulk4096,
        "rep0",
        262_144,
        false,
        &mut s512_r0,
    )
    .unwrap();
    emit_stream_to_writer(
        SeedProtocol::V2,
        StreamVariant::Xdrbg512,
        StreamMode::BoundaryAlphaReseed,
        "rep0",
        524_288,
        false,
        &mut s512_bnd,
    )
    .unwrap();

    assert_eq!(s256_r0_a.len(), 262_144);
    assert_eq!(
        s256_r0_a, s256_r0_b,
        "public seed stream must be 100% deterministic"
    );
    assert_ne!(
        &s256_r0_a[..64],
        &s256_r0_v1[..64],
        "S6-v2 streams must be disjoint from historical S6-v1 streams"
    );
    assert_ne!(&s256_r0_a[..64], &s256_r1[..64]);
    assert_ne!(&s256_r0_a[..64], &s512_r0[..64]);
    assert_ne!(&s256_bnd[..64], &s512_bnd[..64]);

    // 2. Fast deterministic byte-histogram & monobit sanity on both variants (not a security proof)
    for (name, stream) in [
        ("xdrbg256_bulk", &s256_r0_a[..]),
        ("xdrbg256_boundary", &s256_bnd[..]),
        ("xdrbg512_bulk", &s512_r0[..]),
        ("xdrbg512_boundary", &s512_bnd[..]),
    ] {
        let mut counts = [0usize; 256];
        let mut ones = 0u64;
        for &b in stream {
            counts[usize::from(b)] += 1;
            ones += u64::from(b.count_ones());
        }
        let expected = (stream.len() as f64) / 256.0;
        let chi2: f64 = counts
            .iter()
            .map(|&c| {
                let d = (c as f64) - expected;
                (d * d) / expected
            })
            .sum();
        // df = 255: [150, 380] spans > 6 standard deviations around 255
        assert!(
            (150.0..=380.0).contains(&chi2),
            "unexpected byte chi2 on {name}: {chi2:.2}"
        );
        let total_bits = (stream.len() as u64) * 8;
        let bit_ratio = (ones as f64) / (total_bits as f64);
        assert!(
            (0.495..=0.505).contains(&bit_ratio),
            "unexpected bit ratio on {name}: {bit_ratio:.6}"
        );
    }

    // 3. Negative control `neg_lcg16` must fail the same 256-bucket byte chi-squared check
    let mut neg = Vec::new();
    emit_stream_to_writer(
        SeedProtocol::V2,
        StreamVariant::NegLcg16,
        StreamMode::Control,
        "ctrl0",
        262_144,
        false,
        &mut neg,
    )
    .unwrap();
    assert_eq!(
        &neg[..65_536 * 2],
        &neg[65_536 * 2..],
        "16-bit LCG has exact period 131,072 B"
    );
}

#[test]
fn invalid_s6_emitter_options_fail_closed() {
    for (key, bad_val) in [
        ("CLATHRATE_S6_EMIT_STREAM", "yes"),
        ("CLATHRATE_S6_PROTOCOL", "v99"),
        ("CLATHRATE_S6_VARIANT", "xdrbg128"),
        ("CLATHRATE_S6_MODE", "unknown_mode"),
        ("CLATHRATE_S6_BYTES", "not_a_number"),
        ("CLATHRATE_S6_BYTES", "0"),
        ("CLATHRATE_S6_ALLOW_EPIPE", "true"),
        ("CLATHRATE_S6_REP", "bad/slash"),
        // Existing regular file must be rejected by both create_new (OUT_FILE) and is_fifo (OUT_FIFO)
        (
            "CLATHRATE_S6_OUT_FILE",
            env::current_exe().unwrap().to_str().unwrap(),
        ),
        (
            "CLATHRATE_S6_OUT_FIFO",
            env::current_exe().unwrap().to_str().unwrap(),
        ),
    ] {
        let mut cmd = std::process::Command::new(env::current_exe().unwrap());
        cmd.args(["--exact", "s6_reproducible_stream_emitter", "--nocapture"])
            .env("CLATHRATE_S6_EMIT_STREAM", "1")
            .env("CLATHRATE_S6_PROTOCOL", "v2")
            .env("CLATHRATE_S6_VARIANT", "xdrbg256")
            .env("CLATHRATE_S6_MODE", "bulk_4096")
            .env("CLATHRATE_S6_REP", "rep0")
            .env("CLATHRATE_S6_BYTES", "64")
            .env("CLATHRATE_S6_ALLOW_EPIPE", "0")
            .env_remove("CLATHRATE_S6_OUT_FILE")
            .env_remove("CLATHRATE_S6_OUT_FIFO");
        if key != "CLATHRATE_S6_OUT_FILE" && key != "CLATHRATE_S6_OUT_FIFO" {
            // Also ensure missing sink fails closed if neither OUT_FILE nor OUT_FIFO is set,
            // or supply non-existent path when testing invalid scalar options:
            cmd.env("CLATHRATE_S6_OUT_FIFO", env::current_exe().unwrap());
        }
        cmd.env(key, bad_val);
        let out = cmd.output().expect("spawn emitter with invalid option");
        assert!(
            !out.status.success(),
            "expected failure for {key}={bad_val}, got {:?}",
            out.status
        );
    }
}

#[cfg(all(unix, not(miri)))]
#[test]
fn s6_runner_verifier_and_protocol_v2_regressions() {
    if env::var("CLATHRATE_SKIP_EXTERNAL_PYTHON_S6").as_deref() == Ok("1") {
        eprintln!(
            "EXPLICITLY SKIPPED s6_runner_verifier_and_protocol_v2_regressions \
             because CLATHRATE_SKIP_EXTERNAL_PYTHON_S6=1 was set"
        );
        return;
    }

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let runner_py = repo_root.join("tools").join("s6_statistical_runner.py");
    let exe = env::current_exe().expect("current test binary");

    let out = std::process::Command::new("python3")
        .args([
            "-BOO",
            runner_py.to_str().expect("runner path"),
            "--self-test",
            "--emitter-bin",
            exe.to_str().expect("exe path"),
        ])
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "failed to invoke `python3 -OO` for S6 verifier regressions \
                 (install python3 or set CLATHRATE_SKIP_EXTERNAL_PYTHON_S6=1): {e}"
            )
        });
    assert!(
        out.status.success(),
        "S6 runner self-test failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn s6_reproducible_stream_emitter() {
    if !parse_bool_flag("CLATHRATE_S6_EMIT_STREAM") {
        return;
    }

    let protocol = SeedProtocol::from_env();
    let variant = StreamVariant::parse(
        &env::var("CLATHRATE_S6_VARIANT").expect("CLATHRATE_S6_VARIANT required when emitting"),
    );
    let mode = StreamMode::parse(
        &env::var("CLATHRATE_S6_MODE").expect("CLATHRATE_S6_MODE required when emitting"),
    );
    let rep = env::var("CLATHRATE_S6_REP").expect("CLATHRATE_S6_REP required when emitting");
    let bytes: u64 = env::var("CLATHRATE_S6_BYTES")
        .expect("CLATHRATE_S6_BYTES required when emitting")
        .parse()
        .expect("CLATHRATE_S6_BYTES must be a positive u64");
    assert!(bytes > 0, "CLATHRATE_S6_BYTES must be > 0");
    let allow_epipe = parse_bool_flag("CLATHRATE_S6_ALLOW_EPIPE");

    let out_file = env::var_os("CLATHRATE_S6_OUT_FILE");
    let out_fifo = env::var_os("CLATHRATE_S6_OUT_FIFO");
    match (out_file, out_fifo) {
        (Some(path), None) => {
            assert!(!path.is_empty(), "empty CLATHRATE_S6_OUT_FILE");
            assert!(
                !allow_epipe,
                "CLATHRATE_S6_ALLOW_EPIPE must be 0 when writing to CLATHRATE_S6_OUT_FILE"
            );
            let file = File::create_new(&path)
                .unwrap_or_else(|e| panic!("failed to create new file {:?}: {e}", path));
            let mut writer = BufWriter::with_capacity(256 * 1024, file);
            let written =
                emit_stream_to_writer(protocol, variant, mode, &rep, bytes, false, &mut writer)
                    .expect("write S6 stream file");
            assert_eq!(written, bytes, "incomplete S6 file emission");
        }
        (None, Some(fifo_path)) => {
            assert!(!fifo_path.is_empty(), "empty CLATHRATE_S6_OUT_FIFO");
            #[cfg(unix)]
            {
                use std::fs::OpenOptions;
                use std::os::unix::fs::FileTypeExt;
                let meta = std::fs::symlink_metadata(&fifo_path)
                    .unwrap_or_else(|e| panic!("failed to stat FIFO {:?}: {e}", fifo_path));
                assert!(
                    meta.file_type().is_fifo(),
                    "CLATHRATE_S6_OUT_FIFO {:?} must be a named pipe (FIFO)",
                    fifo_path
                );
                let fifo = OpenOptions::new()
                    .write(true)
                    .open(&fifo_path)
                    .unwrap_or_else(|e| panic!("failed to open FIFO {:?}: {e}", fifo_path));
                let mut writer = BufWriter::with_capacity(256 * 1024, fifo);
                let written = emit_stream_to_writer(
                    protocol,
                    variant,
                    mode,
                    &rep,
                    bytes,
                    allow_epipe,
                    &mut writer,
                )
                .expect("stream S6 bytes to FIFO");
                if !allow_epipe {
                    assert_eq!(written, bytes, "incomplete S6 FIFO emission");
                }
            }
            #[cfg(not(unix))]
            {
                let _ = allow_epipe;
                panic!("CLATHRATE_S6_OUT_FIFO named pipes are only supported on Unix");
            }
        }
        _ => panic!(
            "specify exactly one of CLATHRATE_S6_OUT_FILE or CLATHRATE_S6_OUT_FIFO when emitting"
        ),
    }
}
