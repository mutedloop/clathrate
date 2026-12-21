// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

//! Compiles a pinned, SHA-256-verified `smuellerdd/leancrypto` portable C subset
//! (`SHA3-512`, `SHAKE256`, `SHAKE512`, `XDRBG-256`, `XDRBG-512`) and `c_shim/lc_diff_shim.c`
//! for differential conformance and fuzzing against `clathrate-core`.
//!
//! All `91` transitive C source files, `.in` templates, and headers are SHA-256-verified and
//! copied into an isolated staging tree under `OUT_DIR` before compilation so unverified files
//! in `LEANCRYPTO_SRC_DIR` or `target/leancrypto-cache/` can never be `#include`d.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const LEANCRYPTO_COMMIT: &str = "ae226383c45583ce0718c584a3cba69340ac4aad";
const LEANCRYPTO_TARBALL_URL: &str = "https://codeload.github.com/smuellerDD/leancrypto/tar.gz/ae226383c45583ce0718c584a3cba69340ac4aad";
const LEANCRYPTO_TARBALL_SHA256: &str =
    "a311ef4dc7a3dc38312804f9b20b068b1cdf53981930ce75dc58299a5c489f8d";

/// Complete transitive closure (`91` files) of compiled C sources, `.in` templates, and headers.
const PINNED_SOURCE_DIGESTS: &[(&str, &str)] = &[
    (
        "drng/api/lc_rng.h",
        "7a423be3477c21d24a5e142b8a3c263b6391315a83956f9226cf4b8893919e05",
    ),
    (
        "drng/api/lc_xdrbg.h",
        "bba86692d649ebdad2e5f2a9a5370a1337d947ed4d129a75854df17d81b47c28",
    ),
    (
        "drng/src/rng_api.c",
        "cadecec4978df57a9f6f0d1b862db5e24d89094ded265170778457053846fa9c",
    ),
    (
        "drng/src/rng_api_non_fips.c",
        "21450cc114254002dc4b2a7905d3f2c218ab645201e8e15faf2f77c45201e317",
    ),
    (
        "drng/src/seeded_rng.h",
        "e4bd27c426fd4595b8f4e36bea7526a29183a1050693f5c107ee8701b03d182a",
    ),
    (
        "drng/src/xdrbg.c",
        "3519491dd61f0178dc3e340de5e530ecae33e1632dee9b29ce06ee98afb8d924",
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
        "drng/src/xdrbg_internal.h",
        "cc823a55756aca2f2bbf939bd6fc0c58afec1830e1a53c5f7f9cd53f1d442e47",
    ),
    (
        "hash/api/lc_ascon_hash.h.in",
        "7635affcafe186d5ba55c8063d82220cbd9d58317b79abc044c2619babb145a6",
    ),
    (
        "hash/api/lc_cshake.h",
        "6afc3ef531db44ccbcc8240d6bae36918143df38152dbde3aeab4f8d7cbafc43",
    ),
    (
        "hash/api/lc_hash.h.in",
        "973008e3895822f4522d71879f238d04daaa56ac6d2ee67e99b1b54deeffcd39",
    ),
    (
        "hash/api/lc_sha256.h",
        "651e79303d47cce493302b8ebfbc76660f134fbaa8da3d955a312e41c5c37781",
    ),
    (
        "hash/api/lc_sha3.h",
        "dd056beea77e5b7c13ed2583ffc69db7984aa564df6fb61ca7bd1f3f431b9097",
    ),
    (
        "hash/api/lc_sha512.h",
        "30d37706579f785c4bf00978ad102d31c4159a3b8574934dcbdb36b0b6b398e2",
    ),
    (
        "hash/api/sha3_arm_asm.h",
        "35746216f7485691c843103b362c3c1a9baf24e2121db495ba130680fbb0a33c",
    ),
    (
        "hash/api/sha3_arm_ce.h",
        "2ce14163daf6af13e06852b55bf3035bc258564f955ce0b4f031b4c8a14d32cf",
    ),
    (
        "hash/api/sha3_arm_neon.h",
        "a2310334351ff7a43ffa95083963fe4db8cb6a86a4fd45e109c2b72ce4ec00d1",
    ),
    (
        "hash/api/sha3_avx2.h",
        "c422120d0d8e6e8d9014b259b4790c08c0e8c134433fb3d23676d5e5b67d2ea7",
    ),
    (
        "hash/api/sha3_avx512.h",
        "f4378a0aa09c2f7c1f06cb84425ab96f5ce85f2a75aa42fffe488053f7e06f5f",
    ),
    (
        "hash/api/sha3_c.h",
        "09d641dd1c729c30d15a57e4941eb4342525bb3a9fda8ecf7f8b65390cf19867",
    ),
    (
        "hash/api/sha3_riscv_asm.h",
        "217db9ac19485f3fb76e12eb592c1adfbd5f3df3f0da2b4e335b4c4ce4010e00",
    ),
    (
        "hash/src/ascon_null.c",
        "a8ba5baaab3a7461df8e6c33cb3e070ec598cace83910ac68228f6247b25d6f6",
    ),
    (
        "hash/src/cshake.c",
        "e407d04c853b207e39dcda4ce5b3eab1f126a575e8f8d4f31a6b07ed83cc2a32",
    ),
    (
        "hash/src/hash.c",
        "25a9d8de34b112d40f6d82f0ad2855ade929b96252cc57ab9c4670b2db6a793e",
    ),
    (
        "hash/src/hash_alg_status.c",
        "c18370e568c42d818f110929f2a8a0af430788504c7cd16fe592d4bb006aea20",
    ),
    (
        "hash/src/hash_common.h",
        "21d33e9e0a5a03478b31fda630629b0cc495a3112346db8207ee78f1e1c7879e",
    ),
    (
        "hash/src/keccak_internal.h",
        "725ea38b0ef907009e5237986bfe4232dde391c9315ece3a87e3f5a57f2c17c4",
    ),
    (
        "hash/src/sha3_arm_asm_null.c",
        "850a87e7045f17b5a8288f661fd489860025326d8645787bb04691e3c29d06b8",
    ),
    (
        "hash/src/sha3_arm_ce_null.c",
        "0c0131f746c4ab49780233f3f579998daa01e5a19f8a701353ef8ce3a41fe46c",
    ),
    (
        "hash/src/sha3_arm_neon_null.c",
        "f443c8a129f1a10c52678316e234be3b8b273e5f415990c117b35737cf9e4474",
    ),
    (
        "hash/src/sha3_avx2_null.c",
        "5b0e9aeb2004465c5c0d300dfb0e31156a8c3f2769f0078b288ef519d49424f0",
    ),
    (
        "hash/src/sha3_avx512_null.c",
        "d6dd8d39a23e1c3759e667c4a89ba8de5cf1bcbe28f3b4cb270aa3eec2a39f13",
    ),
    (
        "hash/src/sha3_c.c",
        "78ad399edc770b21c76a55e36a70d9a9cb9000e8a1102605974cbed2e019c0e6",
    ),
    (
        "hash/src/sha3_common.h",
        "1bb7f4025371f38cff2c54e55a66061b7559f79a6a824c29466a17571e8e18a0",
    ),
    (
        "hash/src/sha3_riscv_asm_null.c",
        "28aa22426128327cfc3e05ec4a9caf7a13590831aff935baffb1151fed083dfc",
    ),
    (
        "hash/src/sha3_riscv_asm_zbb_null.c",
        "7a4181048fd2323ba1481a00c76fb959fea8cddd164b676fdad3a4e8a1bfc3da",
    ),
    (
        "hash/src/sha3_selector.c",
        "b71e391e927e42ee2d30c575a6ad20e2f0dba5f39360b112963a3ac3df71c2cf",
    ),
    (
        "hash/src/sha3_selftest.c",
        "be4a372c45947517925f3bc951615969271cd0540a349da6be088c84c24d1ca4",
    ),
    (
        "hash/src/sha3_selftest.h",
        "4b3c55d74f66a6dfebe3c6a9048786ff6843e81dc0e89e4bd3076da7b9ab49fd",
    ),
    (
        "hash/src/sponge_common.h",
        "e00ce1be2422529bd6263a87cc2ca0ade408dc24cffb81bed636f5383d609765",
    ),
    (
        "internal/api/alignment.h",
        "8c008e02d126830caa3e90eb2d32879340ae73c87cb84fb15748c946b5b7a85b",
    ),
    (
        "internal/api/alignment_x86.h",
        "368dd04d9c3c0d87f05f5b8187f875f57763e6f6a0ee6ce85a65eb4177915fff",
    ),
    (
        "internal/api/atomic.h",
        "420420579a1b408124ba6b12d48406a49ce07722abc91996c254b71b0a2f8040",
    ),
    (
        "internal/api/bitshift.h",
        "bb9f95289e8687e04ada915c1a26a8d89647a51f550e12e6f70cccae18cf62c0",
    ),
    (
        "internal/api/bitshift_be.h",
        "ba38032d90983a8e6fe083eea476d75b5e7cc8107119235f7fca24393e2b58f5",
    ),
    (
        "internal/api/bitshift_le.h",
        "e9365be46da6f389859bd6d179b98fa335f47cc13807d5114812f25c19ef6677",
    ),
    (
        "internal/api/build_bug_on.h",
        "839be0328a5286743ed3da37b6bdc1b123896a29b2e7a6142bc33f63b4a30870",
    ),
    (
        "internal/api/compare.h",
        "b6f7436919c7e81a2bdbd350ee1312789b6c43a6ef0683c03852145e05235c90",
    ),
    (
        "internal/api/conv_be_le.h",
        "f10f1ac22575b3a01d3dac69e4716337a02b1460a817bd572e1f142cc8026751",
    ),
    (
        "internal/api/cpufeatures.h",
        "19e5d2f8c6c1419e94a031e4b89c3a0612fc6d93caeb6a8e77ef1287f5253d98",
    ),
    (
        "internal/api/ext_headers.h",
        "f9cc4c759487dec28c85e955fe1950d805900053a3322957a4443f474875015f",
    ),
    (
        "internal/api/ext_headers_arm.h",
        "8b92b96d50eea970042877d984b2de644656ad07c4f7a626cd9bcc8167f95996",
    ),
    (
        "internal/api/ext_headers_internal.h",
        "42a2e66b2f15c8a0a4633a11d63a105560ecb8c6e3d8c5ae8904ca815d62a904",
    ),
    (
        "internal/api/ext_headers_riscv.h",
        "809cc488c4a273492c421510cd0b386c9b39b97886ee2cffc6672039bb5f1fa0",
    ),
    (
        "internal/api/ext_headers_x86.h",
        "af68c252047253ade2411339dd82aee4a154b80a9c6c32ada34dabae62eba8d7",
    ),
    (
        "internal/api/fips_integrity_check.h",
        "f7677b8516ff6b97d5b0dff905001e1fc86ca42cb00027e4d20e7110551e04c7",
    ),
    (
        "internal/api/fips_mode.h",
        "efd1d3b47a0a7144454b265215f335331e6047a031b156920a3c77a64ce1b54f",
    ),
    (
        "internal/api/helper.h",
        "9f2f7f221952b9bceda68d177f267977f3d02419777bec1a83f5625f345130f0",
    ),
    (
        "internal/api/initialization.h",
        "75f42d9ebeb83b7651fb281e0b6f15d1436aa9eae32c661f460f737e23e449d2",
    ),
    (
        "internal/api/lc_export.h",
        "42b755b195aaa3a084c90653c738f8cc5d3529e6b80a1bda9a43cd4f0dbd994e",
    ),
    (
        "internal/api/lc_memcmp_secure.h",
        "3cca7c01d5ca85ebc128326b56e534c904b87b26a8a8139eaf5394202e1a4b2d",
    ),
    (
        "internal/api/lc_memcpy_secure.h",
        "d642a7a9f30a8c67603f1d17420ddefb1424c9f9a960a24886b7c3ac3b9e4be4",
    ),
    (
        "internal/api/lc_memory_support.h.in",
        "1591bd42d76152b1e58416e6694d0a765da8e9973a538d053ffaaf32bdc8bc25",
    ),
    (
        "internal/api/lc_memset_secure.h",
        "ac0b1d2cc1254c057d3582793a987b054a21fe30e87d0596195793a4e8202218",
    ),
    (
        "internal/api/lc_status.h",
        "58b0a0096667952daad766e497110046c5b9138d7b0185cbda3c05eef071a7d5",
    ),
    (
        "internal/api/left_encode.h",
        "330b4236c84bf0f0b1d25f8d211287fe152ada2e0825054460581f9b47a7476f",
    ),
    (
        "internal/api/math_helper.h",
        "a4342d411c82de9214da3714f018afb17987166016a9f1bcdc645792fe6aabc1",
    ),
    (
        "internal/api/null_buffer.h",
        "06369c3c536b45020a0bc1ce4618b099db99e68e936397f3b16ca617671de554",
    ),
    (
        "internal/api/ret_checkers.h",
        "c2983c1c3828a9638eeaedad19d81ddbeda1a2035488ad27e880f0716ce62ec9",
    ),
    (
        "internal/api/rotate.h",
        "f88529d469cb029672964a069da00a5a34045f97c9f1076d9376e4ff69b6bd72",
    ),
    (
        "internal/api/sidechannel_resistance.h",
        "818a6e69511a225005d255260b5471019cc2eafff46e538025588d299109c18c",
    ),
    (
        "internal/api/status_algorithms.h",
        "b6a8e8b7a4545e2e3dcea280b57a8f2a80ca3089a4816f05579ff511ae235689",
    ),
    (
        "internal/api/timecop.h",
        "434289ae65e4d0e255701c0e55d65b4cf6a8b41e85feadfad11c5e49bcd70ac2",
    ),
    (
        "internal/api/visibility.h",
        "f4379b43151b46cebcc32ebe698ca892b29532867aa838fdcdf55f6333df2a8b",
    ),
    (
        "internal/api/xor.h",
        "ed1eb19a0ff7c74e5dd75e88451e1673ed3125bab0f9542183a0145c56dd35dc",
    ),
    (
        "internal/src/architecture_posix.c",
        "f3c9ddb64b6c5325d24395b059c3c79488fbccad0f5362eb136952c533ab5be4",
    ),
    (
        "internal/src/architecture_windows.c",
        "f206f08e28c00f5dea7113438ea109c9a87e7a375f13b96701f30a9c6e41ca94",
    ),
    (
        "internal/src/compare.c",
        "25a61fa55f0d421e1046c33701f71fe2361158a2ba300aa07a57c40d116a0ef6",
    ),
    (
        "internal/src/cpufeatures_none.c",
        "77aedac1ed7f622cf77437f7fa6c3457227f6eeba83e054a28c292cedf3a155f",
    ),
    (
        "internal/src/fips_integrity_checker_none.c",
        "5f79ee0a7eed4b84449fc0c375b05590efe6fd742fb73279a034f31157268d05",
    ),
    (
        "internal/src/fips_mode.c",
        "f3888dcaf8ba0916dfdb153edb0ce743965e283ae6e0ab47b6047f4693486a25",
    ),
    (
        "internal/src/left_encode.c",
        "13bf9a6e7323b11e6c7f6f5837fd4d49d856c47e6a6f310457d71806816122ee",
    ),
    (
        "internal/src/memcmp_secure_c.c",
        "0d048aedc86c0b5b18eda63ae176ba4e6831866fad12706e1e2743b9842a8805",
    ),
    (
        "internal/src/memcmp_secure_internal.h",
        "905a6dde917d8334ad928a2da697e7bee33fd33776eff9a95570e715d3750e31",
    ),
    (
        "internal/src/memcpy_secure_c.c",
        "db0caa20ec97b96f9312abe7f7ee76fa4472daa78215bc7ecef8010337d4419d",
    ),
    (
        "internal/src/memcpy_secure_internal.h",
        "6338831c8793ba60c2e6aadc5054052209d4d148b57fcfd136289aa0db434b64",
    ),
    (
        "internal/src/memory_support.c",
        "4a3421415f155e14ea6b8c9ab5577b8feb464f1b82f4751d39fd7c60b52e05fc",
    ),
    (
        "internal/src/null_buffer.c",
        "7c9fdffc1d0848d067706a6c6055effc7477b991e2ce67f99bc4f9c25b11a4db",
    ),
    (
        "internal/src/status_algorithms.c",
        "da3a76a8e9b208e52ab1827cbbf4102f26449e031aab0c7b29a22f633e170dc6",
    ),
    (
        "internal/src/status_api.c",
        "aa47b550251d8b232a47a6aaea809a9b09a879287a01abc898555ca8d6f6e727",
    ),
];

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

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

fn remove_dir_if_exists(path: &Path) -> Result<(), String> {
    if path.exists() {
        fs::remove_dir_all(path)
            .map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
    }
    Ok(())
}

fn emit_pinned_rerun_triggers(src_root: &Path) {
    for &(rel, _) in PINNED_SOURCE_DIGESTS {
        println!("cargo:rerun-if-changed={}", src_root.join(rel).display());
    }
}

fn resolve_leancrypto_sources(manifest_dir: &Path) -> Result<PathBuf, String> {
    if let Ok(custom_dir) = env::var("LEANCRYPTO_SRC_DIR") {
        let p = PathBuf::from(&custom_dir);
        verify_pinned_leancrypto_tree(&p)
            .map_err(|e| format!("LEANCRYPTO_SRC_DIR failed pinned revision verification: {e}"))?;
        emit_pinned_rerun_triggers(&p);
        return Ok(p);
    }

    let cache_base = manifest_dir
        .parent()
        .ok_or_else(|| "fuzz/ must reside inside repository root".to_string())?
        .join("target")
        .join("leancrypto-cache");
    fs::create_dir_all(&cache_base)
        .map_err(|e| format!("failed to create {}: {e}", cache_base.display()))?;

    let extracted = cache_base.join(format!("leancrypto-{LEANCRYPTO_COMMIT}"));
    if verify_pinned_leancrypto_tree(&extracted).is_ok() {
        emit_pinned_rerun_triggers(&extracted);
        return Ok(extracted);
    }
    remove_dir_if_exists(&extracted)?;

    let pid = std::process::id();
    let staging_path = cache_base.join(format!("staging-{pid}"));
    remove_dir_if_exists(&staging_path)?;
    fs::create_dir_all(&staging_path)
        .map_err(|e| format!("failed to create {}: {e}", staging_path.display()))?;
    let _staging_guard = TempDirGuard(staging_path.clone());

    let tarball = staging_path.join("leancrypto.tar.gz");
    let status = Command::new("curl")
        .args([
            "-fsSL",
            "--retry",
            "3",
            LEANCRYPTO_TARBALL_URL,
            "-o",
            tarball.to_str().ok_or("non-utf8 tarball path")?,
        ])
        .status()
        .map_err(|e| {
            format!(
                "curl is required to fetch pinned smuellerdd/leancrypto archive (or set LEANCRYPTO_SRC_DIR): {e}"
            )
        })?;
    if !status.success() {
        return Err(format!(
            "failed to download {LEANCRYPTO_TARBALL_URL} (exit: {status})"
        ));
    }

    let tarball_bytes = fs::read(&tarball)
        .map_err(|e| format!("failed to read downloaded {}: {e}", tarball.display()))?;
    let actual_tar_sha = sha256_hex(&tarball_bytes);
    if actual_tar_sha != LEANCRYPTO_TARBALL_SHA256 {
        return Err(format!(
            "downloaded leancrypto tarball SHA-256 mismatch: got {actual_tar_sha}, expected {LEANCRYPTO_TARBALL_SHA256}"
        ));
    }

    let tar_status = Command::new("tar")
        .args([
            "-xzf",
            tarball.to_str().ok_or("non-utf8 tarball path")?,
            "-C",
            staging_path.to_str().ok_or("non-utf8 staging path")?,
        ])
        .status()
        .map_err(|e| format!("tar is required to unpack leancrypto archive: {e}"))?;
    if !tar_status.success() {
        return Err(format!(
            "failed to unpack leancrypto archive (exit: {tar_status})"
        ));
    }

    let staged_tree = staging_path.join(format!("leancrypto-{LEANCRYPTO_COMMIT}"));
    verify_pinned_leancrypto_tree(&staged_tree)?;

    if !extracted.exists() {
        if let Err(e) = fs::rename(&staged_tree, &extracted) {
            if !extracted.exists() {
                return Err(format!(
                    "failed to move {} to {}: {e}",
                    staged_tree.display(),
                    extracted.display()
                ));
            }
        }
    }

    verify_pinned_leancrypto_tree(&extracted)?;
    emit_pinned_rerun_triggers(&extracted);
    Ok(extracted)
}

/// Copies only the `91` SHA-256-verified files into an isolated directory under `OUT_DIR`
/// and renders the three Meson `.in` headers so no unverified file can ever be `#include`d.
fn materialize_confined_tree(lc_root: &Path, out_dir: &Path) -> Result<(PathBuf, PathBuf), String> {
    let confined_src = out_dir.join("lc_verified_src");
    remove_dir_if_exists(&confined_src)?;
    for &(rel, expected_sha) in PINNED_SOURCE_DIGESTS {
        let src = lc_root.join(rel);
        let bytes = fs::read(&src).map_err(|e| format!("read {}: {e}", src.display()))?;
        let actual_sha = sha256_hex(&bytes);
        if actual_sha != expected_sha {
            return Err(format!(
                "SHA-256 mismatch while staging {}: got {actual_sha}, expected {expected_sha}",
                src.display()
            ));
        }
        let dst = confined_src.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::write(&dst, &bytes).map_err(|e| format!("write {}: {e}", dst.display()))?;
    }

    let gen_inc = out_dir.join("lc_generated_inc");
    fs::create_dir_all(&gen_inc).map_err(|e| format!("mkdir {}: {e}", gen_inc.display()))?;

    let hash_h = fs::read_to_string(confined_src.join("hash/api/lc_hash.h.in"))
        .map_err(|e| format!("read lc_hash.h.in: {e}"))?
        .replace("@hash_common_alignment@", "8");
    fs::write(gen_inc.join("lc_hash.h"), hash_h).map_err(|e| format!("write lc_hash.h: {e}"))?;

    let ascon_h = fs::read_to_string(confined_src.join("hash/api/lc_ascon_hash.h.in"))
        .map_err(|e| format!("read lc_ascon_hash.h.in: {e}"))?
        .replace(
            "#mesondefine LC_DEF_ASCON_AVX512",
            "/* #undef LC_DEF_ASCON_AVX512 */",
        );
    fs::write(gen_inc.join("lc_ascon_hash.h"), ascon_h)
        .map_err(|e| format!("write lc_ascon_hash.h: {e}"))?;

    let mut mem_h = fs::read_to_string(confined_src.join("internal/api/lc_memory_support.h.in"))
        .map_err(|e| format!("read lc_memory_support.h.in: {e}"))?;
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
    fs::write(gen_inc.join("lc_memory_support.h"), mem_h)
        .map_err(|e| format!("write lc_memory_support.h: {e}"))?;

    Ok((confined_src, gen_inc))
}

fn compiler_is_apple_clang(compiler: &cc::Tool) -> bool {
    let out = Command::new(compiler.path()).arg("--version").output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).contains("Apple clang"),
        Err(_) => false,
    }
}

fn rustflags_enable_asan() -> bool {
    if env::var("CLATHRATE_FUZZ_C_ASAN").as_deref() == Ok("1") {
        return true;
    }
    if let Ok(encoded) = env::var("CARGO_ENCODED_RUSTFLAGS") {
        if encoded
            .split('\x1f')
            .any(|f| f.contains("sanitizer=address"))
        {
            return true;
        }
    }
    false
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=c_shim/lc_diff_shim.h");
    println!("cargo:rerun-if-changed=c_shim/lc_diff_shim.c");
    println!("cargo:rerun-if-env-changed=LEANCRYPTO_SRC_DIR");
    println!("cargo:rerun-if-env-changed=CLATHRATE_FUZZ_C_ASAN");
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=CFLAGS");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    let raw_lc_root = resolve_leancrypto_sources(&manifest_dir)
        .unwrap_or_else(|e| panic!("failed to resolve pinned leancrypto sources: {e}"));
    let (confined_lc, gen_inc) = materialize_confined_tree(&raw_lc_root, &out_dir)
        .unwrap_or_else(|e| panic!("failed to stage verified leancrypto tree: {e}"));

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
        .include(confined_lc.join("internal/api"))
        .include(confined_lc.join("hash/api"))
        .include(confined_lc.join("hash/src"))
        .include(confined_lc.join("drng/api"))
        .include(confined_lc.join("drng/src"))
        .file(manifest_dir.join("c_shim/lc_diff_shim.c"));

    for rel in lc_c_files {
        build.file(confined_lc.join(rel));
    }

    if target_os != "windows" {
        build
            .flag_if_supported("-std=gnu11")
            .flag_if_supported("-fwrapv")
            .flag_if_supported("-fno-strict-aliasing")
            .define("_GNU_SOURCE", None)
            .define("_POSIX_C_SOURCE", Some("200809L"));

        if rustflags_enable_asan() {
            let compiler = build.get_compiler();
            build
                .flag("-fno-omit-frame-pointer")
                .flag_if_supported("-fsanitize=fuzzer-no-link");
            // Apple Xcode clang renames `__asan_version_mismatch_check_v8` to an Apple-private
            // symbol incompatible with rustc's upstream LLVM ASan runtime; upstream LLVM clang
            // and GCC on Linux (or Homebrew LLVM clang) share `__asan_version_mismatch_check_v8`.
            if !compiler_is_apple_clang(&compiler) {
                build.flag("-fsanitize=address");
            }
        }
    }

    build.compile("leancrypto_diff_shim");
}
