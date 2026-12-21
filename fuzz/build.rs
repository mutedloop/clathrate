// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

//! Compiles a pinned, SHA-256-verified `smuellerdd/leancrypto` portable C subset
//! (`SHA3-512`, `SHAKE256`, `SHAKE512`, `XDRBG-256`, `XDRBG-512`) and `c_shim/lc_diff_shim.c`
//! for differential conformance and fuzzing against `clathrate-core`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const LEANCRYPTO_COMMIT: &str = "ae226383c45583ce0718c584a3cba69340ac4aad";
const LEANCRYPTO_TARBALL_URL: &str = "https://codeload.github.com/smuellerDD/leancrypto/tar.gz/ae226383c45583ce0718c584a3cba69340ac4aad";
const LEANCRYPTO_TARBALL_SHA256: &str =
    "a311ef4dc7a3dc38312804f9b20b068b1cdf53981930ce75dc58299a5c489f8d";

const PINNED_SOURCE_DIGESTS: &[(&str, &str)] = &[
    (
        "drng/src/xdrbg.c",
        "3519491dd61f0178dc3e340de5e530ecae33e1632dee9b29ce06ee98afb8d924",
    ),
    (
        "drng/api/lc_xdrbg.h",
        "bba86692d649ebdad2e5f2a9a5370a1337d947ed4d129a75854df17d81b47c28",
    ),
    (
        "drng/src/xdrbg256.c",
        "e539b6deded75fa5b2b9d03174a206af4a9b2fef837b84e416cbe58c3f3fd030",
    ),
    (
        "drng/src/xdrbg512.c",
        "8ca204b2d714cff43682826a1242499236ab957920fe4689c0ebe8302d235359",
    ),
    (
        "hash/src/sha3_c.c",
        "78ad399edc770b21c76a55e36a70d9a9cb9000e8a1102605974cbed2e019c0e6",
    ),
];

/// Self-contained FIPS 180-4 SHA-256 so `fuzz/build.rs` verifies upstream tarballs and
/// source files without adding cryptographic crates to `[build-dependencies]`.
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (dst, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *dst = dst.wrapping_add(add);
        }
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{word:08x}");
    }
    hex
}

fn verify_pinned_leancrypto_tree(src_root: &Path) -> Result<(), String> {
    for &(rel, expected_sha) in PINNED_SOURCE_DIGESTS {
        let p = src_root.join(rel);
        let bytes = fs::read(&p).map_err(|e| format!("missing {}: {e}", p.display()))?;
        let actual_sha = sha256_hex(&bytes);
        if actual_sha != expected_sha {
            return Err(format!(
                "SHA-256 mismatch on {}: got {actual_sha}, expected {expected_sha} (commit {LEANCRYPTO_COMMIT})",
                p.display()
            ));
        }
    }
    Ok(())
}

fn resolve_leancrypto_sources(manifest_dir: &Path) -> PathBuf {
    println!("cargo:rerun-if-env-changed=LEANCRYPTO_SRC_DIR");
    if let Ok(custom_dir) = env::var("LEANCRYPTO_SRC_DIR") {
        let p = PathBuf::from(custom_dir);
        verify_pinned_leancrypto_tree(&p).unwrap_or_else(|e| {
            panic!("LEANCRYPTO_SRC_DIR failed pinned revision verification: {e}")
        });
        return p;
    }

    let cache_base = manifest_dir
        .parent()
        .expect("fuzz/ parent repo root")
        .join("target")
        .join("leancrypto-cache");
    fs::create_dir_all(&cache_base).expect("create target/leancrypto-cache");

    let extracted = cache_base.join(format!("leancrypto-{LEANCRYPTO_COMMIT}"));
    if verify_pinned_leancrypto_tree(&extracted).is_ok() {
        return extracted;
    }

    let pid = std::process::id();
    let staging = cache_base.join(format!("staging-{pid}"));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).expect("create staging directory");

    let tarball = staging.join("leancrypto.tar.gz");
    let status = Command::new("curl")
        .args([
            "-fsSL",
            "--retry",
            "3",
            LEANCRYPTO_TARBALL_URL,
            "-o",
            tarball.to_str().expect("utf-8 tarball path"),
        ])
        .status()
        .expect("curl is required to fetch pinned smuellerdd/leancrypto archive (or set LEANCRYPTO_SRC_DIR)");
    assert!(
        status.success(),
        "failed to download {LEANCRYPTO_TARBALL_URL} (exit: {status})"
    );

    let tarball_bytes = fs::read(&tarball).expect("read downloaded leancrypto tarball");
    let actual_tar_sha = sha256_hex(&tarball_bytes);
    assert_eq!(
        actual_tar_sha, LEANCRYPTO_TARBALL_SHA256,
        "downloaded leancrypto tarball SHA-256 mismatch"
    );

    let tar_status = Command::new("tar")
        .args([
            "-xzf",
            tarball.to_str().expect("utf-8 tarball path"),
            "-C",
            staging.to_str().expect("utf-8 staging path"),
        ])
        .status()
        .expect("tar is required to unpack pinned leancrypto archive");
    assert!(
        tar_status.success(),
        "failed to unpack leancrypto archive (exit: {tar_status})"
    );

    let staged_tree = staging.join(format!("leancrypto-{LEANCRYPTO_COMMIT}"));
    verify_pinned_leancrypto_tree(&staged_tree)
        .expect("unpacked leancrypto archive failed file-level SHA-256 verification");

    if !extracted.exists() {
        let _ = fs::rename(&staged_tree, &extracted);
    }
    let _ = fs::remove_dir_all(&staging);

    verify_pinned_leancrypto_tree(&extracted)
        .expect("cached leancrypto directory failed SHA-256 verification");
    extracted
}

fn generate_configured_headers(lc_root: &Path, out_dir: &Path) -> PathBuf {
    let gen_inc = out_dir.join("lc_generated_inc");
    fs::create_dir_all(&gen_inc).expect("create lc_generated_inc");

    let hash_h = fs::read_to_string(lc_root.join("hash/api/lc_hash.h.in"))
        .expect("read lc_hash.h.in")
        .replace("@hash_common_alignment@", "8");
    fs::write(gen_inc.join("lc_hash.h"), hash_h).expect("write lc_hash.h");

    let ascon_h = fs::read_to_string(lc_root.join("hash/api/lc_ascon_hash.h.in"))
        .expect("read lc_ascon_hash.h.in")
        .replace(
            "#mesondefine LC_DEF_ASCON_AVX512",
            "/* #undef LC_DEF_ASCON_AVX512 */",
        );
    fs::write(gen_inc.join("lc_ascon_hash.h"), ascon_h).expect("write lc_ascon_hash.h");

    let mut mem_h = fs::read_to_string(lc_root.join("internal/api/lc_memory_support.h.in"))
        .expect("read lc_memory_support.h.in");
    for sym in [
        "LC_DEF_HOST_X86_64",
        "LC_DEF_HOST_ARM32_NEON",
        "LC_DEF_HOST_AARCH64",
    ] {
        mem_h = mem_h.replace(
            &format!("#mesondefine {sym}"),
            &format!("/* #undef {sym} */"),
        );
    }
    fs::write(gen_inc.join("lc_memory_support.h"), mem_h).expect("write lc_memory_support.h");

    gen_inc
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    println!("cargo:rerun-if-changed=c_shim/lc_diff_shim.h");
    println!("cargo:rerun-if-changed=c_shim/lc_diff_shim.c");

    let lc_root = resolve_leancrypto_sources(&manifest_dir);
    let gen_inc = generate_configured_headers(&lc_root, &out_dir);

    let arch_src = if target_os == "windows" {
        "internal/src/architecture_windows.c"
    } else {
        "internal/src/architecture_posix.c"
    };

    let lc_c_files = [
        "hash/src/hash.c",
        "hash/src/hash_alg_status.c",
        "hash/src/sha3_c.c",
        "hash/src/sha3_selector.c",
        "hash/src/sha3_selftest.c",
        "hash/src/cshake.c",
        "hash/src/sha3_arm_asm_null.c",
        "hash/src/sha3_arm_ce_null.c",
        "hash/src/sha3_arm_neon_null.c",
        "hash/src/sha3_avx2_null.c",
        "hash/src/sha3_avx512_null.c",
        "hash/src/sha3_riscv_asm_null.c",
        "hash/src/sha3_riscv_asm_zbb_null.c",
        "hash/src/ascon_null.c",
        "drng/src/rng_api.c",
        "drng/src/rng_api_non_fips.c",
        "drng/src/xdrbg.c",
        "drng/src/xdrbg256.c",
        "drng/src/xdrbg512.c",
        "internal/src/compare.c",
        "internal/src/fips_mode.c",
        "internal/src/fips_integrity_checker_none.c",
        "internal/src/left_encode.c",
        "internal/src/memcmp_secure_c.c",
        "internal/src/memcpy_secure_c.c",
        "internal/src/memory_support.c",
        "internal/src/null_buffer.c",
        "internal/src/status_algorithms.c",
        "internal/src/status_api.c",
        "internal/src/cpufeatures_none.c",
        arch_src,
    ];

    let mut build = cc::Build::new();
    build
        .opt_level(2)
        .warnings(false)
        .include(&gen_inc)
        .include(manifest_dir.join("c_shim"))
        .include(lc_root.join("internal/api"))
        .include(lc_root.join("hash/api"))
        .include(lc_root.join("hash/src"))
        .include(lc_root.join("drng/api"))
        .include(lc_root.join("drng/src"))
        .file(manifest_dir.join("c_shim/lc_diff_shim.c"));

    for rel in lc_c_files {
        build.file(lc_root.join(rel));
    }

    if target_os != "windows" {
        build
            .flag_if_supported("-std=gnu11")
            .flag_if_supported("-fwrapv")
            .flag_if_supported("-fno-strict-aliasing")
            .define("_GNU_SOURCE", None)
            .define("_POSIX_C_SOURCE", Some("200809L"));
    }

    build.compile("leancrypto_diff_shim");
}
