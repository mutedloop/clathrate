// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0
// For NIST test data provenance, see THIRD_PARTY_NOTICES.md.

#![forbid(unsafe_code)]

//! Sprint 2 Cryptographic Conformance Suite (`clathrate-core`).
//!
//! Verifies `Sha3_512`, `Shake256`, `Shake512`, `Xdrbg256`, `Xdrbg512`, and
//! `EntropyAccumulator` against:
//! 1. Officially published NIST FIPS 202 CSRC example PDFs (`0`-bit, `1600`-bit, and `4096`-bit
//!    XOF outputs) and NIST CAVS 19.0 `.rsp` byte-oriented test vectors (`ShortMsg`, `LongMsg`,
//!    and `VariableOut` across sponge rate boundaries).
//! 2. An in-repo, distinct-representation 3D bit-array (`[[[bool; 64]; 5]; 5]`) specification
//!    model of FIPS 202 Section 3.1-3.3 (`theta`, `rho`, `pi`, `chi`, `iota` with Algorithm 5
//!    LFSR) and bit-level `pad10*1` sponge construction (no shared `u64` lane, table, cursor,
//!    or byte-padding code; note this is an internal specification model, not an external
//!    third-party library).
//! 3. External OpenSSL (`python3` `_hashlib` `sha3_512` and `shake_256`) differential execution
//!    across sponge, conditioning, and `Xdrbg256` instantiate/generate/reseed transcripts.
//!    Fails closed by default if `python3` or OpenSSL `_hashlib` is unavailable (unless
//!    `CLATHRATE_SKIP_EXTERNAL_OPENSSL=1` is explicitly set by the caller).
//! 4. Exhaustively verified matrix coverage of initialization, reseeding, additional-input
//!    boundaries (`0..=84` and rejection at `85`), empty `generate` ratcheting, and sponge/chunk
//!    boundaries (`r-1, r, r+1`, `MAX_CHUNK-1, MAX_CHUNK, MAX_CHUNK+1`, `2*MAX_CHUNK+-1`,
//!    `3*MAX_CHUNK+-1`).

use std::collections::BTreeSet;
use std::env;
use std::process::Command;
use std::sync::OnceLock;

use clathrate_core::{
    EntropyAccumulator, EntropySource, MAX_ALPHA_BYTES, MonitoredSource, QuorumPolicy, SeedSource,
    Sha3_512, Shake256, Shake512, SourceKind, SourceReadError, Xdrbg256, Xdrbg512, XdrbgError,
    xdrbg_encode_tag,
};

// ============================================================================
// IN-REPO 3D BIT-CUBE FIPS 202 SECTION 3.2 + TOSC 2024 SPECIFICATION MODEL
// ============================================================================

type BitCube = [[[bool; 64]; 5]; 5];

fn fips202_lfsr_rc(t: usize) -> bool {
    if t.is_multiple_of(255) {
        return true;
    }
    let mut r = [true, false, false, false, false, false, false, false];
    for _ in 1..=(t % 255) {
        let mut r9 = [false; 9];
        r9[1..9].copy_from_slice(&r);
        let feedback = r9[8];
        r9[0] ^= feedback;
        r9[4] ^= feedback;
        r9[5] ^= feedback;
        r9[6] ^= feedback;
        r.copy_from_slice(&r9[0..8]);
    }
    r[0]
}

fn bits_to_cube(s: &[bool; 1600]) -> BitCube {
    let mut a: BitCube = [[[false; 64]; 5]; 5];
    for x in 0..5 {
        for y in 0..5 {
            for z in 0..64 {
                a[x][y][z] = s[64 * (5 * y + x) + z];
            }
        }
    }
    a
}

fn cube_to_bits(a: &BitCube) -> [bool; 1600] {
    let mut s = [false; 1600];
    for x in 0..5 {
        for y in 0..5 {
            for z in 0..64 {
                s[64 * (5 * y + x) + z] = a[x][y][z];
            }
        }
    }
    s
}

fn keccak_p_1600_24_bits(s: &mut [bool; 1600]) {
    let mut a = bits_to_cube(s);

    for round in 0..24 {
        // Algorithm 1: theta
        let mut c = [[false; 64]; 5];
        for x in 0..5 {
            for z in 0..64 {
                c[x][z] = a[x][0][z] ^ a[x][1][z] ^ a[x][2][z] ^ a[x][3][z] ^ a[x][4][z];
            }
        }
        let mut d = [[false; 64]; 5];
        for x in 0..5 {
            for z in 0..64 {
                d[x][z] = c[(x + 4) % 5][z] ^ c[(x + 1) % 5][(z + 63) % 64];
            }
        }
        for (col, d_col) in a.iter_mut().zip(d.iter()) {
            for lane in col.iter_mut() {
                for (bit, &d_bit) in lane.iter_mut().zip(d_col.iter()) {
                    *bit ^= d_bit;
                }
            }
        }

        // Algorithm 2: rho
        let mut a_rho = a;
        let (mut x, mut y) = (1usize, 0usize);
        for t in 0..24 {
            let shift = ((t + 1) * (t + 2) / 2) % 64;
            for z in 0..64 {
                a_rho[x][y][z] = a[x][y][(z + 64 - shift) % 64];
            }
            (x, y) = (y, (2 * x + 3 * y) % 5);
        }

        // Algorithm 3: pi
        let mut a_pi: BitCube = [[[false; 64]; 5]; 5];
        for px in 0..5 {
            for py in 0..5 {
                for z in 0..64 {
                    a_pi[px][py][z] = a_rho[(px + 3 * py) % 5][px][z];
                }
            }
        }

        // Algorithm 4: chi
        let mut a_chi: BitCube = [[[false; 64]; 5]; 5];
        for cx in 0..5 {
            for cy in 0..5 {
                for z in 0..64 {
                    a_chi[cx][cy][z] = a_pi[cx][cy][z]
                        ^ ((!a_pi[(cx + 1) % 5][cy][z]) & a_pi[(cx + 2) % 5][cy][z]);
                }
            }
        }

        // Algorithm 5: iota (memoized per-round bits from Algorithm 5 LFSR)
        static RC_BITS: OnceLock<[[bool; 7]; 24]> = OnceLock::new();
        let rc_table = RC_BITS.get_or_init(|| {
            let mut tbl = [[false; 7]; 24];
            for (r, row) in tbl.iter_mut().enumerate() {
                for (j, slot) in row.iter_mut().enumerate() {
                    *slot = fips202_lfsr_rc(j + 7 * r);
                }
            }
            tbl
        });
        for (j, &rc_bit) in rc_table[round].iter().enumerate() {
            let bit_pos = (1usize << j) - 1;
            if rc_bit {
                a_chi[0][0][bit_pos] = !a_chi[0][0][bit_pos];
            }
        }

        a = a_chi;
    }

    *s = cube_to_bits(&a);
}

fn ref_keccak_sponge_bytes(
    rate_bytes: usize,
    domain_bits: &[bool],
    msg: &[u8],
    out_bytes: usize,
) -> Vec<u8> {
    let rate_bits = rate_bytes * 8;
    let out_bits = out_bytes * 8;

    let mut p = Vec::with_capacity(msg.len() * 8 + domain_bits.len() + rate_bits);
    for &byte in msg {
        for bit_idx in 0..8 {
            p.push(((byte >> bit_idx) & 1) != 0);
        }
    }
    p.extend_from_slice(domain_bits);

    // FIPS 202 Section 5.1: pad10*1(x, m)
    let j = (rate_bits - ((p.len() + 2) % rate_bits)) % rate_bits;
    p.push(true);
    p.resize(p.len() + j, false);
    p.push(true);
    assert_eq!(p.len() % rate_bits, 0);

    let mut s = [false; 1600];
    for block in p.chunks_exact(rate_bits) {
        for (slot, &bit) in s[..rate_bits].iter_mut().zip(block.iter()) {
            *slot ^= bit;
        }
        keccak_p_1600_24_bits(&mut s);
    }

    let mut z = Vec::with_capacity(out_bits + rate_bits);
    if out_bits > 0 {
        loop {
            z.extend_from_slice(&s[..rate_bits]);
            if z.len() >= out_bits {
                break;
            }
            keccak_p_1600_24_bits(&mut s);
        }
    }

    let mut out = vec![0u8; out_bytes];
    for (byte_idx, slot) in out.iter_mut().enumerate() {
        let mut acc = 0u8;
        for bit_idx in 0..8 {
            if z[byte_idx * 8 + bit_idx] {
                acc |= 1u8 << bit_idx;
            }
        }
        *slot = acc;
    }
    out
}

fn ref_sha3_512(msg: &[u8]) -> [u8; 64] {
    // FIPS 202 Section 6.1: SHA3-512(M) = KECCAK[1024](M || 01, 512)
    let v = ref_keccak_sponge_bytes(72, &[false, true], msg, 64);
    v.try_into().unwrap()
}

fn ref_shake256(msg: &[u8], out_bytes: usize) -> Vec<u8> {
    // FIPS 202 Section 6.2: SHAKE256(M, d) = KECCAK[512](M || 1111, d)
    ref_keccak_sponge_bytes(136, &[true, true, true, true], msg, out_bytes)
}

fn ref_shake512(msg: &[u8], out_bytes: usize) -> Vec<u8> {
    // leancrypto extension: SHAKE512(M, d) = KECCAK[1024](M || 1111, d)
    ref_keccak_sponge_bytes(72, &[true, true, true, true], msg, out_bytes)
}

/// Clean-room ToSC 2024 Algorithm 2 reference model parameterized by XOF rate, `|V|`, and `maxout`.
struct RefXdrbg {
    rate_bytes: usize,
    state_len: usize,
    max_chunk: usize,
    v: Vec<u8>,
}

impl RefXdrbg {
    fn new_256() -> Self {
        Self {
            rate_bytes: 136,
            state_len: 64,
            max_chunk: 344,
            v: Vec::new(),
        }
    }

    fn new_512() -> Self {
        Self {
            rate_bytes: 72,
            state_len: 128,
            max_chunk: 304,
            v: Vec::new(),
        }
    }

    fn xof(&self, input: &[u8], out_len: usize) -> Vec<u8> {
        ref_keccak_sponge_bytes(self.rate_bytes, &[true, true, true, true], input, out_len)
    }

    fn instantiate(&mut self, seed: &[u8], alpha: &[u8]) {
        assert!(alpha.len() <= MAX_ALPHA_BYTES);
        let mut msg = Vec::with_capacity(seed.len() + alpha.len() + 1);
        msg.extend_from_slice(seed);
        msg.extend_from_slice(alpha);
        msg.push(alpha.len() as u8); // 0 * 85 + |alpha|
        self.v = self.xof(&msg, self.state_len);
    }

    fn reseed(&mut self, seed: &[u8], alpha: &[u8]) {
        assert!(!self.v.is_empty());
        assert!(alpha.len() <= MAX_ALPHA_BYTES);
        let mut msg = Vec::with_capacity(self.state_len + seed.len() + alpha.len() + 1);
        msg.extend_from_slice(&self.v);
        msg.extend_from_slice(seed);
        msg.extend_from_slice(alpha);
        msg.push(85 + (alpha.len() as u8)); // 1 * 85 + |alpha|
        self.v = self.xof(&msg, self.state_len);
    }

    /// Single ToSC 2024 Algorithm 2 `GENERATE(V', l, alpha)` call (`l <= maxout`).
    fn generate_single_call(&mut self, out_len: usize, alpha: &[u8]) -> Vec<u8> {
        assert!(!self.v.is_empty());
        assert!(out_len <= self.max_chunk);
        assert!(alpha.len() <= MAX_ALPHA_BYTES);
        let mut msg = Vec::with_capacity(self.state_len + alpha.len() + 1);
        msg.extend_from_slice(&self.v);
        msg.extend_from_slice(alpha);
        msg.push(170 + (alpha.len() as u8)); // 2 * 85 + |alpha|
        let t = self.xof(&msg, self.state_len + out_len);
        self.v.copy_from_slice(&t[..self.state_len]);
        t[self.state_len..].to_vec()
    }

    /// Multi-chunk generation matching `clathrate`: `alpha` on chunk 0, empty `&[]` on `i >= 1`.
    fn generate_clathrate_chunked(&mut self, out_len: usize, alpha: &[u8]) -> Vec<u8> {
        if out_len == 0 {
            return self.generate_single_call(0, alpha);
        }
        let mut out = Vec::with_capacity(out_len);
        let mut remaining = out_len;
        let mut first = true;
        while remaining > 0 {
            let chunk_len = remaining.min(self.max_chunk);
            let chunk_alpha = if first { alpha } else { &[] };
            out.extend_from_slice(&self.generate_single_call(chunk_len, chunk_alpha));
            remaining -= chunk_len;
            first = false;
        }
        out
    }

    /// Multi-chunk generation matching `leancrypto` / `CycloneCRYPTO`: `alpha` repeated on all chunks.
    fn generate_repeated_alpha_chunked(&mut self, out_len: usize, alpha: &[u8]) -> Vec<u8> {
        if out_len == 0 {
            return self.generate_single_call(0, alpha);
        }
        let mut out = Vec::with_capacity(out_len);
        let mut remaining = out_len;
        while remaining > 0 {
            let chunk_len = remaining.min(self.max_chunk);
            out.extend_from_slice(&self.generate_single_call(chunk_len, alpha));
            remaining -= chunk_len;
        }
        out
    }
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let s = core::str::from_utf8(pair).unwrap();
            u8::from_str_radix(s, 16).unwrap()
        })
        .collect()
}

fn deterministic_pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let x = (i as u64)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add((salt as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
            ((x >> 24) ^ x) as u8
        })
        .collect()
}

// ============================================================================
// 1. PINNED OFFICIAL NIST FIPS 202 CSRC & CAVS 19.0 VECTORS
// ============================================================================

#[test]
fn official_nist_fips202_csrc_and_cavp_vectors() {
    let msg_1600 = [0xA3u8; 200];

    // 1A. Official NIST CSRC Intermediate-Value Example PDFs:
    // - SHA3-512_Msg0.pdf   (sha256: 6d0a6fecea7babaffe9f3b09058fdb1590576e52b9dbfe0a637705db6f7de248)
    // - SHA3-512_1600.pdf   (sha256: 2f5f6ca71c3bd7bf3e99d142f7c4035b1e3fea95d7fc7e7a79a38ce995388211)
    // - SHAKE256_Msg0.pdf   (sha256: d736c1a93eb6440e1e6b640402e31ea5258281b2b9237f84ea0ba4186518fc59)
    // - SHAKE256_Msg1600.pdf(sha256: f4226f5c72914e5d2b331812c5973d8d685c8af1ccb97c2a3a2fd1c02fd173d1)
    assert_eq!(
        Sha3_512::digest(b"").as_slice(),
        decode_hex(
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        )
    );
    assert_eq!(
        Sha3_512::digest(&msg_1600).as_slice(),
        decode_hex(
            "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca8\
             1b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00"
        )
    );

    let mut xof_empty = Shake256::new();
    let mut out_512 = [0u8; 512]; // 4096 bits from SHAKE256_Msg0.pdf
    xof_empty.squeeze(&mut out_512);
    assert_eq!(
        &out_512[..32],
        decode_hex("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
    );
    assert_eq!(
        &out_512[480..512],
        decode_hex("ab0bae316339894304e35877b0c28a9b1fd166c796b9cc258a064a8f57e27f2a")
    );

    let mut xof_1600 = Shake256::new();
    xof_1600.absorb(&msg_1600);
    let mut out_1600 = [0u8; 512]; // 4096 bits from SHAKE256_Msg1600.pdf
    xof_1600.squeeze(&mut out_1600);
    assert_eq!(
        &out_1600[..64],
        decode_hex(
            "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d\
             2d700caae7396ece96604440577da4f3aa22aeb8857f961c4cd8e06f0ae6610b"
        )
    );

    // 1B. Official NIST CAVS 19.0 Byte-Oriented SHA3-512 Vectors
    // Archive: sha-3bytetestvectors.zip (sha256: cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c)
    // - SHA3_512ShortMsg.rsp (sha256: f73a39d8091d58c9225cfad8e6d8cfa3e8d67532c7029bf376baef0d0d86d5b6)
    // - SHA3_512LongMsg.rsp  (sha256: 142aab2fc0fd41809b1efdf48819e4f863985fb8d5cb30694acf7c8e7080d20e)
    let cavp_sha3_512: &[(&str, &str)] = &[
        // Len = 8 (1 B)
        (
            "e5",
            "150240baf95fb36f8ccb87a19a41767e7aed95125075a2b2dbba6e565e1ce857\
             5f2b042b62e29a04e9440314a821c6224182964d8b557b16a492b3806f4c39c1",
        ),
        // Len = 568 (71 B = r - 1)
        (
            "b0de0430c200d74bf41ea0c92f8f28e11b68006a884e0d4b0d884533ee58b38a\
             438cc1a75750b6434f467e2d0cd9aa4052ceb793291b93ef83fd5d8620456ce1\
             aff2941b3605a4",
            "9e9e469ca9226cd012f5c9cc39c96adc22f420030fcee305a0ed27974e3c8027\
             01603dac873ae4476e9c3d57e55524483fc01adaef87daa9e304078c59802757",
        ),
        // Len = 576 (72 B = exact rate r)
        (
            "0ce9f8c3a990c268f34efd9befdb0f7c4ef8466cfdb01171f8de70dc5fefa92a\
             cbe93d29e2ac1a5c2979129f1ab08c0e77de7924ddf68a209cdfa0adc62f85c1\
             8637d9c6b33f4ff8",
            "b018a20fcf831dde290e4fb18c56342efe138472cbe142da6b77eea4fce52588\
             c04c808eb32912faa345245a850346faec46c3a16d39bd2e1ddb1816bc57d2da",
        ),
        // Len = 1160 (145 B = 2*r + 1, SHA3_512LongMsg.rsp first record)
        (
            "664ef2e3a7059daf1c58caf52008c5227e85cdcb83b4c59457f02c508d4f4f69\
             f826bd82c0cffc5cb6a97af6e561c6f96970005285e58f21ef6511d26e709889\
             a7e513c434c90a3cf7448f0caeec7114c747b2a0758a3b4503a7cf0c69873ed3\
             1d94dbef2b7b2f168830ef7da3322c3d3e10cafb7c2c33c83bbf4c46a31da90c\
             ff3bfd4ccc6ed4b310758491eeba603a76",
            "e5825ff1a3c070d5a52fbbe711854a440554295ffb7a7969a17908d10163bfbe\
             8f1d52a676e8a0137b56a11cdf0ffbb456bc899fc727d14bd8882232549d914e",
        ),
    ];
    for &(msg_hex, md_hex) in cavp_sha3_512 {
        let msg = decode_hex(msg_hex);
        assert_eq!(Sha3_512::digest(&msg).as_slice(), decode_hex(md_hex));
    }

    // 1C. Official NIST CAVS 19.0 Byte-Oriented SHAKE256 Vectors
    // Archive: shakebytetestvectors.zip (sha256: debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7)
    // - SHAKE256ShortMsg.rsp   (sha256: a21dd9180a0f0139fa8d4056919f8194ddaca2f36dc5aafa70723682099d64f5)
    // - SHAKE256LongMsg.rsp    (sha256: f7881838fa013853993bf7e0814de0ab53ee93a4dbc2b7bce5bed7cc81e6985f)
    // - SHAKE256VariableOut.rsp(sha256: 90fb72336900b22284477b76d0868fc2822ae42a114079c6c8a7fbda12eb52ca)
    let cavp_shake256_msg: &[(&str, &str)] = &[
        // Len = 8 (1 B)
        (
            "0f",
            "aabb07488ff9edd05d6a603b7791b60a16d45093608f1badc0c9cc9a9154f215",
        ),
        // Len = 1080 (135 B = r - 1)
        (
            "362f1eb00b37a9613b1ae82b90452579d42f8b1f9ede95f86badc6cdf04c9b79\
             af08be4bc94d7cac136979026b92a2d44d2b642ea1431b47d75fce61367919f1\
             71486a007cc271d19de0d1c4c6a11c7a2251fe3aee0bb8938a7dd043d0eb0758\
             a4768c95cc9f6f1703075839487879b47c29c10b2c3e5326ac8f363c65aa4ef7\
             6f1b8bd363eb60",
            "c6ce60c1852ea780ed845aac4ca6a30e09f5c0064c9675865178717cfeb1dc97",
        ),
        // Len = 1088 (136 B = exact rate r)
        (
            "d8f12b97f81d47aebbfb7314ff04172cf2be71c3778e238bcccdeecb691fbd54\
             2b00e5b7b1a0abb507f107f781fea700ea7e375fdea9e029754a0ea62216774b\
             da3c59e8783d022360fe9625621c0d93e27f7bc03632942150716f019d048a75\
             2ccc0f93139c55df0f4aaa066a0550cf22e8c54e47d0475ba56b9842a392ffbc\
             6bd98f1e4b64abd1",
            "e2e1c432dd07c2ee89a78f31211c92eeb5306c4fa4db93c4e5cd43080d6079e4",
        ),
        // Len = 1096 (137 B = r + 1, SHAKE256LongMsg.rsp first record)
        (
            "a10d05d7e51e75dc150f640ec4722837220b86df2a3580ca1c826ec22ea25097\
             7e8663634cc4f212663e6f22e3ffc2a81465e194b885a1356fcbcc0072e1738d\
             80d285e21c70a1f4f5f3296ba6e298a69f3715ff63be4850f5be6cb68cdba594\
             8e3b94dbbce82989aa75b97073e55139aac849a894a71c2294a2776ce6588fb5\
             9007b8d796f434da6e",
            "02f17bf86dc7b7f9c3fb96e4b3a10ca574cd0f8dedda50f3dda8008ce9e8fec9",
        ),
    ];
    for &(msg_hex, out_hex) in cavp_shake256_msg {
        let mut xof = Shake256::new();
        xof.absorb(&decode_hex(msg_hex));
        let mut out = [0u8; 32];
        xof.squeeze(&mut out);
        assert_eq!(out.as_slice(), decode_hex(out_hex));
    }

    // SHAKE256VariableOut.rsp rate-boundary output lengths:
    // COUNT=0 (16 b = 2 B), COUNT=665 (1080 b = 135 B), COUNT=670 (1088 b = 136 B),
    // COUNT=675 (1096 b = 137 B), COUNT=1240 (2000 b = 250 B).
    let cavp_shake256_varout: &[(&str, usize, &str)] = &[
        (
            "c61a9188812ae73994bc0d6d4021e31bf124dc72669749111232da7ac29e61c4",
            2,
            "23ce",
        ),
        (
            "8d8001e2c096f1b88e7c9224a086efd4797fbf74a8033a2d422a2b6b8f6747e4",
            135,
            "2e975f6a8a14f0704d51b13667d8195c219f71e6345696c49fa4b9d08e9225d3\
             d39393425152c97e71dd24601c11abcfa0f12f53c680bd3ae757b8134a9c10d4\
             29615869217fdd5885c4db174985703a6d6de94a667eac3023443a8337ae1bc6\
             01b76d7d38ec3c34463105f0d3949d78e562a039e4469548b609395de5a4fd43\
             c46ca9fd6ee29a",
        ),
        (
            "dc886df3f69c49513de3627e9481db5871e8ee88eb9f99611541930a8bc885e0",
            136,
            "00648afbc5e651649db1fd82936b00dbbc122fb4c877860d385c4950d56de7e0\
             96d613d7a3f27ed8f26334b0ccc1407b41dccb23dfaa529818d1125cd5348092\
             524366b85fabb97c6cd1e6066f459bcc566da87ec9b7ba36792d118ac39a4cce\
             f6192bbf3a54af18e57b0c146101f6aeaa822bc4b4c9708b09f0b3bab41bcce9\
             64d999d1107bd7c2",
        ),
        (
            "8d8001e2c096f1b88e7c9224a086efd4797fbf74a8033a2d422a2b6b8f6747e4",
            137,
            "2e975f6a8a14f0704d51b13667d8195c219f71e6345696c49fa4b9d08e9225d3\
             d39393425152c97e71dd24601c11abcfa0f12f53c680bd3ae757b8134a9c10d4\
             29615869217fdd5885c4db174985703a6d6de94a667eac3023443a8337ae1bc6\
             01b76d7d38ec3c34463105f0d3949d78e562a039e4469548b609395de5a4fd43\
             c46ca9fd6ee29ada5e",
        ),
        (
            "dc886df3f69c49513de3627e9481db5871e8ee88eb9f99611541930a8bc885e0",
            250,
            "00648afbc5e651649db1fd82936b00dbbc122fb4c877860d385c4950d56de7e0\
             96d613d7a3f27ed8f26334b0ccc1407b41dccb23dfaa529818d1125cd5348092\
             524366b85fabb97c6cd1e6066f459bcc566da87ec9b7ba36792d118ac39a4cce\
             f6192bbf3a54af18e57b0c146101f6aeaa822bc4b4c9708b09f0b3bab41bcce9\
             64d999d1107bd7c27af989ebe1e104a35478df362ec4c9628f5ea29cc1164b92\
             960d42068a59b1ddcb8875722ed59df36ea654d97b6bf39e5075121ec93f8a8e\
             a6ee5d923997ae8a9d4c315a3d074e3ff83dfa26490f0f5b00a3cc3f110f0f76\
             1eaac885a3d1eee302014191733bf77b4d58cca49258897d6460",
        ),
    ];
    for &(msg_hex, out_len, out_hex) in cavp_shake256_varout {
        let mut xof = Shake256::new();
        xof.absorb(&decode_hex(msg_hex));
        let mut out = vec![0u8; out_len];
        xof.squeeze(&mut out);
        assert_eq!(out, decode_hex(out_hex));
    }
}

#[test]
fn fips180_4_canonical_messages_under_fips202_cross_check() {
    // Canonical FIPS 180-4 / OpenSSL test strings ("abc", 448-bit, 896-bit) evaluated under
    // SHA3-512 and SHAKE256 (cross-checked against OpenSSL 4.1.1 and the bit-level spec model;
    // kept distinct from official NIST FIPS 202 PDF/CAVP files above).
    let msg_448 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let msg_896 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

    assert_eq!(
        Sha3_512::digest(b"abc").as_slice(),
        decode_hex(
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        )
    );
    assert_eq!(
        Sha3_512::digest(msg_448).as_slice(),
        decode_hex(
            "04a371e84ecfb5b8b77cb48610fca8182dd457ce6f326a0fd3d7ec2f1e91636d\
             ee691fbe0c985302ba1b0d8dc78c086346b533b49c030d99a27daf1139d6e75e"
        )
    );
    assert_eq!(
        Sha3_512::digest(msg_896).as_slice(),
        decode_hex(
            "afebb2ef542e6579c50cad06d2e578f9f8dd6881d7dc824d26360feebf18a4fa\
             73e3261122948efcfd492e74e82e2189ed0fb440d187f382270cb455f21dd185"
        )
    );

    for (msg, expected_hex) in [
        (
            &msg_448[..],
            "4d8c2dd2435a0128eefbb8c36f6f87133a7911e18d979ee1ae6be5d4fd2e3329\
             40d8688a4e6a59aa8060f1f9bc996c05aca3c696a8b66279dc672c740bb224ec",
        ),
        (
            &msg_896[..],
            "98be04516c04cc73593fef3ed0352ea9f6443942d6950e29a372a681c3deaf45\
             35423709b02843948684e029010badcc0acd8303fc85fdad3eabf4f78cae1656",
        ),
    ] {
        let mut xof = Shake256::new();
        xof.absorb(msg);
        let mut out = [0u8; 64];
        xof.squeeze(&mut out);
        assert_eq!(out.as_slice(), decode_hex(expected_hex));
    }
}

// ============================================================================
// 2. IN-REPO BIT-LEVEL FIPS 202 SPEC MODEL & INCREMENTAL STREAMING BOUNDARIES
// ============================================================================

#[test]
fn bit_level_fips202_spec_model_matches_all_three_sponges_at_boundaries() {
    let input_lengths = [
        0usize, 1, 2, 3, 71, 72, 73, 135, 136, 137, 143, 144, 145, 200, 215, 216, 217, 271, 272,
        273,
    ];
    let squeeze_lengths = [
        0usize, 1, 32, 64, 71, 72, 73, 128, 135, 136, 137, 271, 272, 273, 303, 304, 305, 343, 344,
        345, 408, 432,
    ];

    for &in_len in &input_lengths {
        let msg = deterministic_pattern(in_len, 0x11);

        // SHA3-512 (rate = 72 B)
        let actual_sha3 = Sha3_512::digest(&msg);
        let expected_sha3 = ref_sha3_512(&msg);
        assert_eq!(
            actual_sha3, expected_sha3,
            "SHA3-512 mismatch at in_len={in_len}"
        );

        // SHAKE256 (rate = 136 B) across critical squeeze lengths
        let max_sq = *squeeze_lengths.iter().max().unwrap();
        let ref_s256_max = ref_shake256(&msg, max_sq);
        let ref_s512_max = ref_shake512(&msg, max_sq);

        for &out_len in &squeeze_lengths {
            let mut s256 = Shake256::new();
            s256.absorb(&msg);
            let mut out256 = vec![0xEEu8; out_len];
            s256.squeeze(&mut out256);
            assert_eq!(
                out256,
                &ref_s256_max[..out_len],
                "SHAKE256 mismatch at in_len={in_len}, out_len={out_len}"
            );

            let mut s512 = Shake512::new();
            s512.absorb(&msg);
            let mut out512 = vec![0xEEu8; out_len];
            s512.squeeze(&mut out512);
            assert_eq!(
                out512,
                &ref_s512_max[..out_len],
                "SHAKE512 mismatch at in_len={in_len}, out_len={out_len}"
            );
        }
    }
}

#[test]
fn incremental_absorb_and_squeeze_chunking_invariance() {
    let payload = deterministic_pattern(350, 0x29);
    let step_sizes = [1usize, 7, 13, 71, 72, 73, 135, 136, 137];

    let oneshot_sha3 = Sha3_512::digest(&payload);
    let mut oneshot_s256_out = [0u8; 450];
    let mut s256_oneshot = Shake256::new();
    s256_oneshot.absorb(&payload);
    s256_oneshot.squeeze(&mut oneshot_s256_out);

    let mut oneshot_s512_out = [0u8; 450];
    let mut s512_oneshot = Shake512::new();
    s512_oneshot.absorb(&payload);
    s512_oneshot.squeeze(&mut oneshot_s512_out);

    for &absorb_step in &step_sizes {
        let mut h = Sha3_512::new();
        h.update(&[]);
        for chunk in payload.chunks(absorb_step) {
            h.update(chunk);
            h.update(&[]);
        }
        let mut digest = [0u8; 64];
        h.finalize_into(&mut digest);
        assert_eq!(digest, oneshot_sha3, "Sha3_512 split step={absorb_step}");

        for &squeeze_step in &step_sizes {
            let mut s256 = Shake256::new();
            for chunk in payload.chunks(absorb_step) {
                s256.absorb(chunk);
            }
            let mut out256 = [0u8; 450];
            s256.squeeze(&mut []);
            for out_chunk in out256.chunks_mut(squeeze_step) {
                s256.squeeze(out_chunk);
            }
            assert_eq!(
                out256, oneshot_s256_out,
                "Shake256 split absorb={absorb_step}, squeeze={squeeze_step}"
            );

            let mut s512 = Shake512::new();
            for chunk in payload.chunks(absorb_step) {
                s512.absorb(chunk);
            }
            let mut out512 = [0u8; 450];
            s512.squeeze(&mut []);
            for out_chunk in out512.chunks_mut(squeeze_step) {
                s512.squeeze(out_chunk);
            }
            assert_eq!(
                out512, oneshot_s512_out,
                "Shake512 split absorb={absorb_step}, squeeze={squeeze_step}"
            );
        }
    }
}

// ============================================================================
// 3. XDRBG-256 & XDRBG-512 LIFECYCLE, RATE/CHUNK BOUNDARY & INTEROP SUITE
// ============================================================================

fn assert_reseed_matrix(
    seen: &BTreeSet<(usize, usize)>,
    seeds: &[usize],
    alphas: &[usize],
    expected_count: usize,
) {
    assert_eq!(seen.len(), expected_count);
    let expected = seeds
        .iter()
        .flat_map(|&seed| alphas.iter().map(move |&alpha| (seed, alpha)));
    assert_eq!(seen, &expected.collect::<BTreeSet<_>>());
}

#[test]
fn xdrbg256_full_lifecycle_and_boundary_conformance() {
    // Exhaustive domain/alpha tag check for valid range 0..=84 and rejection at 85..=255
    for domain in 0u8..=2 {
        for alpha_len in 0..=MAX_ALPHA_BYTES {
            let tag = xdrbg_encode_tag(domain, alpha_len).unwrap();
            assert_eq!(usize::from(tag / 85), usize::from(domain));
            assert_eq!(usize::from(tag % 85), alpha_len);
        }
        for bad_len in [85usize, 86, 128, 255, 1024] {
            assert_eq!(
                xdrbg_encode_tag(domain, bad_len),
                Err(XdrbgError::AlphaTooLong {
                    len: bad_len,
                    max: MAX_ALPHA_BYTES
                })
            );
        }
    }

    // XDRBG-256 boundary matrix:
    // - SHAKE256 rate = 136 B, |V| = 64 B, MAX_CHUNK = 344 B (64 + 344 = 408 = 3 * 136)
    // - First-block output threshold = 136 - 64 = 72 B; second-block = 208 B; third-block = 344 B
    // - Reseed absorption length = 64 + |seed| + |alpha| + 1 (hits 135/136/137 and 271/272/273)
    let x256_seed_lens = [48usize, 64, 71, 72, 73, 135, 136, 137, 200];
    let x256_reseed_lens = [32usize, 64, 70, 71, 72, 73, 135, 136, 137, 207, 208];
    let x256_alpha_lens = [0usize, 1, 7, 16, 39, 51, 52, 53, 70, 71, 72, 83, 84];
    let x256_out_lens = [
        0usize, 1, 32, 64, 71, 72, 73, 135, 136, 137, 207, 208, 209, 343, 344, 345, 687, 688, 689,
        1031, 1032, 1033,
    ];

    let mut seen_x256_seeds = BTreeSet::new();
    let mut seen_x256_init_alphas = BTreeSet::new();
    let mut reseed_pairs = BTreeSet::new();
    let mut seen_x256_outs = BTreeSet::new();

    for &seed_len in &x256_seed_lens {
        seen_x256_seeds.insert(seed_len);
        let seed = deterministic_pattern(seed_len, 0x41);
        for &alpha_len in &x256_alpha_lens {
            seen_x256_init_alphas.insert(alpha_len);
            let alpha = deterministic_pattern(alpha_len, 0x42);

            let mut dut = Xdrbg256::new_unseeded();
            let mut oracle = RefXdrbg::new_256();
            dut.instantiate(&seed, &alpha).unwrap();
            oracle.instantiate(&seed, &alpha);

            for (step, &out_len) in x256_out_lens.iter().enumerate() {
                seen_x256_outs.insert(out_len);
                let gen_alpha = deterministic_pattern((alpha_len + step * 17) % 85, 0x43);
                let mut actual = vec![0xAAu8; out_len];
                dut.generate(&mut actual, &gen_alpha).unwrap();
                let expected = oracle.generate_clathrate_chunked(out_len, &gen_alpha);
                assert_eq!(
                    actual, expected,
                    "Xdrbg256 generate mismatch (seed_len={seed_len}, init_alpha={alpha_len}, out_len={out_len})"
                );
            }
        }
    }

    // Dedicated full Cartesian reseed matrix for XDRBG-256 across all reseed seed & alpha lengths
    {
        let mut dut = Xdrbg256::new_unseeded();
        let mut oracle = RefXdrbg::new_256();
        let init_seed = deterministic_pattern(48, 0x46);
        dut.instantiate(&init_seed, b"x256-reseed-matrix").unwrap();
        oracle.instantiate(&init_seed, b"x256-reseed-matrix");

        for &rseed_len in &x256_reseed_lens {
            let rseed = deterministic_pattern(rseed_len, 0x44);
            for &ralpha_len in &x256_alpha_lens {
                let ralpha = deterministic_pattern(ralpha_len, 0x45);
                dut.reseed(&rseed, &ralpha).unwrap();
                oracle.reseed(&rseed, &ralpha);

                for &probe_len in &[0usize, 72, 344, 345] {
                    let mut actual = vec![0xCCu8; probe_len];
                    dut.generate(&mut actual, &ralpha).unwrap();
                    let expected = oracle.generate_clathrate_chunked(probe_len, &ralpha);
                    assert_eq!(
                        actual, expected,
                        "Xdrbg256 reseed mismatch (rseed_len={rseed_len}, ralpha_len={ralpha_len}, probe_len={probe_len})"
                    );
                }
                assert!(reseed_pairs.insert((rseed.len(), ralpha.len())));
            }
        }
    }

    assert_eq!(
        seen_x256_seeds,
        x256_seed_lens.into_iter().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        seen_x256_init_alphas,
        x256_alpha_lens.into_iter().collect::<BTreeSet<_>>()
    );
    assert_reseed_matrix(&reseed_pairs, &x256_reseed_lens, &x256_alpha_lens, 143);
    assert_eq!(
        seen_x256_outs,
        x256_out_lens.into_iter().collect::<BTreeSet<_>>()
    );
}

#[test]
fn xdrbg512_full_lifecycle_and_boundary_conformance() {
    // XDRBG-512 boundary matrix:
    // - SHAKE512 rate = 72 B, |V| = 128 B, MAX_CHUNK = 304 B (128 + 304 = 432 = 6 * 72)
    // - Block output thresholds: 2*72 - 128 = 16 B, 88 B, 160 B, 232 B, 304 B
    // - Reseed absorption length = 128 + |seed| + |alpha| + 1 (hits 215/216/217 and 287/288/289)
    let x512_seed_lens = [96usize, 128, 143, 144, 145, 215, 216, 217];
    let x512_reseed_lens = [64usize, 72, 86, 87, 88, 89, 144, 158, 159, 160];
    let x512_alpha_lens = [0usize, 1, 14, 15, 16, 22, 23, 24, 43, 83, 84];
    let x512_out_lens = [
        0usize, 1, 15, 16, 17, 71, 72, 73, 87, 88, 89, 159, 160, 161, 231, 232, 233, 303, 304, 305,
        607, 608, 609, 911, 912, 913,
    ];

    let mut seen_x512_seeds = BTreeSet::new();
    let mut seen_x512_init_alphas = BTreeSet::new();
    let mut reseed_pairs = BTreeSet::new();
    let mut seen_x512_outs = BTreeSet::new();

    for &seed_len in &x512_seed_lens {
        seen_x512_seeds.insert(seed_len);
        let seed = deterministic_pattern(seed_len, 0x61);
        for &alpha_len in &x512_alpha_lens {
            seen_x512_init_alphas.insert(alpha_len);
            let alpha = deterministic_pattern(alpha_len, 0x62);

            let mut dut = Xdrbg512::new_unseeded();
            let mut oracle = RefXdrbg::new_512();
            dut.instantiate(&seed, &alpha).unwrap();
            oracle.instantiate(&seed, &alpha);

            for (step, &out_len) in x512_out_lens.iter().enumerate() {
                seen_x512_outs.insert(out_len);
                let gen_alpha = deterministic_pattern((alpha_len + step * 29) % 85, 0x63);
                let mut actual = vec![0x55u8; out_len];
                dut.generate(&mut actual, &gen_alpha).unwrap();
                let expected = oracle.generate_clathrate_chunked(out_len, &gen_alpha);
                assert_eq!(
                    actual, expected,
                    "Xdrbg512 generate mismatch (seed_len={seed_len}, init_alpha={alpha_len}, out_len={out_len})"
                );
            }
        }
    }

    // Dedicated full Cartesian reseed matrix for XDRBG-512 across all reseed seed & alpha lengths
    {
        let mut dut = Xdrbg512::new_unseeded();
        let mut oracle = RefXdrbg::new_512();
        let init_seed = deterministic_pattern(96, 0x66);
        dut.instantiate(&init_seed, b"x512-reseed-matrix").unwrap();
        oracle.instantiate(&init_seed, b"x512-reseed-matrix");

        for &rseed_len in &x512_reseed_lens {
            let rseed = deterministic_pattern(rseed_len, 0x64);
            for &ralpha_len in &x512_alpha_lens {
                let ralpha = deterministic_pattern(ralpha_len, 0x65);
                dut.reseed(&rseed, &ralpha).unwrap();
                oracle.reseed(&rseed, &ralpha);

                for &probe_len in &[0usize, 16, 304, 305] {
                    let mut actual = vec![0x33u8; probe_len];
                    dut.generate(&mut actual, &ralpha).unwrap();
                    let expected = oracle.generate_clathrate_chunked(probe_len, &ralpha);
                    assert_eq!(
                        actual, expected,
                        "Xdrbg512 reseed mismatch (rseed_len={rseed_len}, ralpha_len={ralpha_len}, probe_len={probe_len})"
                    );
                }
                assert!(reseed_pairs.insert((rseed.len(), ralpha.len())));
            }
        }
    }

    assert_eq!(
        seen_x512_seeds,
        x512_seed_lens.into_iter().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        seen_x512_init_alphas,
        x512_alpha_lens.into_iter().collect::<BTreeSet<_>>()
    );
    assert_reseed_matrix(&reseed_pairs, &x512_reseed_lens, &x512_alpha_lens, 110);
    assert_eq!(
        seen_x512_outs,
        x512_out_lens.into_iter().collect::<BTreeSet<_>>()
    );
}

#[test]
fn xdrbg_multichunk_alpha_semantics_explicitly_characterized() {
    let seed = deterministic_pattern(64, 0x71);
    let alpha = b"domain-context-tag";

    // Case 1: Empty alpha (`b""`) across > MAX_CHUNK bytes matches both sequential ToSC 2024
    // maxout calls and the repeated-alpha chunking model inspected in leancrypto/CycloneCRYPTO.
    let mut dut_empty = Xdrbg256::new_unseeded();
    let mut seq_empty = Xdrbg256::new_unseeded();
    let mut lc_empty = RefXdrbg::new_256();
    dut_empty.instantiate(&seed, b"").unwrap();
    seq_empty.instantiate(&seed, b"").unwrap();
    lc_empty.instantiate(&seed, b"");

    let mut out_combined = [0u8; 700]; // 344 + 344 + 12 (3 chunks)
    dut_empty.generate(&mut out_combined, b"").unwrap();

    let mut out_seq = [0u8; 700];
    seq_empty.generate(&mut out_seq[..344], b"").unwrap();
    seq_empty.generate(&mut out_seq[344..688], b"").unwrap();
    seq_empty.generate(&mut out_seq[688..700], b"").unwrap();

    let out_lc = lc_empty.generate_repeated_alpha_chunked(700, b"");
    assert_eq!(out_combined.as_slice(), out_seq.as_slice());
    assert_eq!(out_combined.as_slice(), out_lc.as_slice());

    // Case 2: Non-empty alpha within `<= MAX_CHUNK` (e.g. 344 B) is a single Algorithm 2
    // GENERATE call and matches the repeated-alpha chunking model.
    let mut dut_single = Xdrbg256::new_unseeded();
    let mut lc_single = RefXdrbg::new_256();
    dut_single.instantiate(&seed, b"").unwrap();
    lc_single.instantiate(&seed, b"");
    let mut single_a = [0u8; 344];
    dut_single.generate(&mut single_a, alpha).unwrap();
    let single_lc = lc_single.generate_repeated_alpha_chunked(344, alpha);
    assert_eq!(single_a.as_slice(), single_lc.as_slice());

    // Case 3: Non-empty alpha with `> MAX_CHUNK` (e.g. 700 B):
    // - `clathrate` absorbs `alpha` on chunk 0 (`[..344]`) and `b""` on continuation chunks (`[344..]`).
    // - The repeated-alpha chunking model (matching inspected `leancrypto` / `CycloneCRYPTO` loops)
    //   absorbs `alpha` on every sub-chunk; chunk 0 matches, chunk 1+ diverges.
    let mut dut_multi = Xdrbg256::new_unseeded();
    let mut decomposed = Xdrbg256::new_unseeded();
    let mut lc_multi = RefXdrbg::new_256();
    dut_multi.instantiate(&seed, b"").unwrap();
    decomposed.instantiate(&seed, b"").unwrap();
    lc_multi.instantiate(&seed, b"");

    let mut multi_clathrate = [0u8; 700];
    dut_multi.generate(&mut multi_clathrate, alpha).unwrap();

    let mut multi_decomposed = [0u8; 700];
    decomposed
        .generate(&mut multi_decomposed[..344], alpha)
        .unwrap();
    decomposed
        .generate(&mut multi_decomposed[344..688], b"")
        .unwrap();
    decomposed
        .generate(&mut multi_decomposed[688..700], b"")
        .unwrap();

    let multi_lc = lc_multi.generate_repeated_alpha_chunked(700, alpha);

    assert_eq!(multi_clathrate, multi_decomposed);
    assert_eq!(&multi_clathrate[..344], &multi_lc[..344]);
    assert_ne!(&multi_clathrate[344..], &multi_lc[344..]);
}

// ============================================================================
// 4. EXTERNAL INDEPENDENT OPENSSL / PYTHON HASHLIB DIFFERENTIAL ORACLE
// ============================================================================

struct FixedPatternSource {
    id: &'static str,
    kind: SourceKind,
    h_mbit: u32,
    counter: u64,
}

impl EntropySource for FixedPatternSource {
    fn id(&self) -> &'static str {
        self.id
    }

    fn kind(&self) -> SourceKind {
        self.kind
    }

    fn min_entropy_mbit_per_sample(&self) -> u32 {
        self.h_mbit
    }

    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
        for slot in dest.iter_mut() {
            self.counter = self
                .counter
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *slot = (self.counter >> 32) as u8;
        }
        Ok(dest.len())
    }
}

#[test]
fn external_openssl_hashlib_differential_conformance() {
    if env::var("CLATHRATE_SKIP_EXTERNAL_OPENSSL").as_deref() == Ok("1") {
        eprintln!(
            "EXPLICITLY SKIPPED external_openssl_hashlib_differential_conformance \
             because CLATHRATE_SKIP_EXTERNAL_OPENSSL=1 was set"
        );
        return;
    }

    let py_script = r#"
import hashlib, json, ssl, sys

for name in ("sha3_512", "shake_256"):
    provider = getattr(getattr(hashlib, name, None), "__module__", None)
    if provider != "_hashlib":
        raise RuntimeError(f"expected OpenSSL _hashlib for {name}, got {provider}")
if not ssl.OPENSSL_VERSION:
    raise RuntimeError("missing ssl.OPENSSL_VERSION")

def pattern(length, salt):
    out = bytearray(length)
    for i in range(length):
        x = ((i * 0x9E3779B97F4A7C15) + (salt * 0xBF58476D1CE4E5B9)) & 0xFFFFFFFFFFFFFFFF
        out[i] = ((x >> 24) ^ x) & 0xFF
    return bytes(out)

sha3_lens = [0, 1, 3, 71, 72, 73, 135, 136, 137, 143, 144, 145, 200, 273]
sha3_digests = [hashlib.sha3_512(pattern(n, 0x31)).hexdigest() for n in sha3_lens]

shake_cases = [
    (0, 0), (0, 1), (0, 135), (0, 136), (0, 137), (0, 512),
    (71, 72), (72, 72), (73, 72),
    (135, 273), (136, 273), (137, 273),
    (271, 408), (272, 408), (273, 409),
]
shake_digests = [
    hashlib.shake_256(pattern(in_n, 0x32)).hexdigest(out_n)
    for (in_n, out_n) in shake_cases
]

# Full XDRBG-256 transcript via OpenSSL SHAKE256, including full reseed boundary sweep
def xdrbg256_transcript():
    seed = pattern(73, 0x51)
    init_alpha = pattern(84, 0x52)
    v = hashlib.shake_256(seed + init_alpha + bytes([84])).digest(64)

    # Empty generate with 17-byte alpha (ratchets V)
    a0 = pattern(17, 0x53)
    v = hashlib.shake_256(v + a0 + bytes([170 + 17])).digest(64)

    outputs = []
    for out_len, a_len in [(71, 0), (72, 1), (73, 83), (343, 84), (344, 12), (345, 0), (689, 25)]:
        alpha = pattern(a_len, 0x54)
        rem = out_len
        first = True
        buf = bytearray()
        while rem > 0:
            take = min(rem, 344)
            ca = alpha if first else b""
            tag = 170 + len(ca)
            block = hashlib.shake_256(v + ca + bytes([tag])).digest(64 + take)
            v = block[:64]
            buf.extend(block[64:])
            rem -= take
            first = False
        outputs.append(buf.hex())

    reseed_seed_lens = [32, 64, 70, 71, 72, 73, 135, 136, 137, 207, 208]
    reseed_alpha_lens = [0, 1, 7, 39, 52, 71, 83, 84]
    for rseed_len in reseed_seed_lens:
        rseed = pattern(rseed_len, 0x55)
        for ralpha_len in reseed_alpha_lens:
            ralpha = pattern(ralpha_len, 0x56)
            v = hashlib.shake_256(v + rseed + ralpha + bytes([85 + ralpha_len])).digest(64)
            rem = 345
            first = True
            buf = bytearray()
            while rem > 0:
                take = min(rem, 344)
                ca = ralpha if first else b""
                block = hashlib.shake_256(v + ca + bytes([170 + len(ca)])).digest(64 + take)
                v = block[:64]
                buf.extend(block[64:])
                rem -= take
                first = False
            outputs.append(buf.hex())
    return outputs

# Counter-mode SHA3-512 conditioner transcript matching EntropyAccumulator
def lcg_stream(seed_u64, total_bytes):
    c = seed_u64
    out = bytearray(total_bytes)
    for i in range(total_bytes):
        c = (c * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
        out[i] = (c >> 32) & 0xFF
    return bytes(out)

def conditioner_reference(out_len):
    # MonitoredSource startup consumes 1024 single-byte samples (8 * 128-byte chunks = 1024 B),
    # then pull_healthy_batch pulls 64-byte scratch frames.
    s0 = lcg_stream(0x123456789ABCDEF0, 1024 + 64)
    s1 = lcg_stream(0x0FEDCBA987654321, 1024 + 64)
    batch0 = s0[1024:1088]
    batch1 = s1[1024:1088]

    purpose = b"s2-conditioner-conformance"
    h = hashlib.sha3_512()
    h.update(b"CLATHRATE-SP800-90B-SHA3-512-CONDITIONER-v1:")
    h.update(len(purpose).to_bytes(8, "little"))
    h.update(purpose)

    # Frame 0: non-physical source (index 0, kind 0x4E, 64 B * 7500 mbit = 480000 mbit)
    id0 = b"mock-os"
    h.update(bytes([0xA5, 0, 0x4E]) + len(id0).to_bytes(4, "little") + id0 + (64).to_bytes(4, "little") + batch0)
    # Frame 1: physical source (index 1, kind 0x50, 64 B * 6000 mbit = 384000 mbit)
    id1 = b"mock-phys"
    h.update(bytes([0xA5, 1, 0x50]) + len(id1).to_bytes(4, "little") + id1 + (64).to_bytes(4, "little") + batch1)

    credited_mbit = 64 * 7500 + 64 * 6000
    frames = 2
    h.update(credited_mbit.to_bytes(8, "little"))
    h.update(frames.to_bytes(8, "little"))
    h.update(out_len.to_bytes(8, "little"))

    out = bytearray()
    block_idx = 1
    while len(out) < out_len:
        hb = h.copy()
        hb.update(block_idx.to_bytes(4, "little"))
        out.extend(hb.digest()[: min(64, out_len - len(out))])
        block_idx += 1
    return out.hex()

cond_lens = [63, 64, 65, 127, 128, 129]
print(json.dumps({
    "sha3": sha3_digests,
    "shake": shake_digests,
    "xdrbg256": xdrbg256_transcript(),
    "cond": [conditioner_reference(n) for n in cond_lens],
}))
"#;

    let run_py = |bin: &str| Command::new(bin).args(["-c", py_script]).output();
    #[cfg(not(windows))]
    let output = run_py("python3").unwrap_or_else(|e| {
        panic!(
            "failed to invoke `python3` for external OpenSSL differential conformance \
             (install python3 with OpenSSL _hashlib or set CLATHRATE_SKIP_EXTERNAL_OPENSSL=1 \
             for an explicit offline skip): {e}"
        )
    });
    #[cfg(windows)]
    let output = match run_py("python") {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => run_py("python3"),
        Ok(out) if out.status.code() == Some(9009) => run_py("python3"),
        other => other,
    }
    .unwrap_or_else(|e| {
        panic!(
            "failed to invoke `python` or `python3` for external OpenSSL differential conformance \
             (install Python 3 with OpenSSL _hashlib or set CLATHRATE_SKIP_EXTERNAL_OPENSSL=1 \
             for an explicit offline skip): {e}"
        )
    });
    assert!(
        output.status.success(),
        "python3 OpenSSL differential harness failed (status {:?}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 json output");

    // Extract hex string arrays from compact JSON without adding serde_json to clathrate-core
    let extract_section = |key: &str| -> Vec<String> {
        let marker = format!("\"{key}\": [");
        let alt_marker = format!("\"{key}\":[");
        let start = stdout
            .find(&marker)
            .map(|i| i + marker.len())
            .or_else(|| stdout.find(&alt_marker).map(|i| i + alt_marker.len()))
            .expect("missing JSON key");
        let end = stdout[start..].find(']').expect("missing closing bracket") + start;
        let inner = stdout[start..end].trim();
        if inner.is_empty() {
            return Vec::new();
        }
        inner
            .split(',')
            .map(|item| item.trim().trim_matches('"').to_string())
            .collect()
    };

    // 1. Verify SHA3-512 against OpenSSL
    let sha3_lens = [
        0usize, 1, 3, 71, 72, 73, 135, 136, 137, 143, 144, 145, 200, 273,
    ];
    let exp_sha3 = extract_section("sha3");
    assert_eq!(exp_sha3.len(), sha3_lens.len());
    for (&len, exp_hex) in sha3_lens.iter().zip(exp_sha3.iter()) {
        let actual = Sha3_512::digest(&deterministic_pattern(len, 0x31));
        assert_eq!(
            actual.as_slice(),
            decode_hex(exp_hex),
            "OpenSSL SHA3-512 mismatch at len={len}"
        );
    }

    // 2. Verify SHAKE256 against OpenSSL
    let shake_cases = [
        (0usize, 0usize),
        (0, 1),
        (0, 135),
        (0, 136),
        (0, 137),
        (0, 512),
        (71, 72),
        (72, 72),
        (73, 72),
        (135, 273),
        (136, 273),
        (137, 273),
        (271, 408),
        (272, 408),
        (273, 409),
    ];
    let exp_shake = extract_section("shake");
    assert_eq!(exp_shake.len(), shake_cases.len());
    for (&(in_len, out_len), exp_hex) in shake_cases.iter().zip(exp_shake.iter()) {
        let mut xof = Shake256::new();
        xof.absorb(&deterministic_pattern(in_len, 0x32));
        let mut actual = vec![0u8; out_len];
        xof.squeeze(&mut actual);
        assert_eq!(
            actual,
            decode_hex(exp_hex),
            "OpenSSL SHAKE256 mismatch at ({in_len}, {out_len})"
        );
    }

    // 3. Verify XDRBG-256 multi-step transcript against OpenSSL
    let exp_xdrbg = extract_section("xdrbg256");
    let mut drbg = Xdrbg256::new_unseeded();
    drbg.instantiate(
        &deterministic_pattern(73, 0x51),
        &deterministic_pattern(84, 0x52),
    )
    .unwrap();
    drbg.generate(&mut [], &deterministic_pattern(17, 0x53))
        .unwrap();

    let gen_steps = [
        (71usize, 0usize),
        (72, 1),
        (73, 83),
        (343, 84),
        (344, 12),
        (345, 0),
        (689, 25),
    ];
    let mut step_cursor = 0usize;
    for (idx, &(out_len, a_len)) in gen_steps.iter().enumerate() {
        let mut actual = vec![0u8; out_len];
        drbg.generate(&mut actual, &deterministic_pattern(a_len, 0x54))
            .unwrap();
        assert_eq!(
            actual,
            decode_hex(&exp_xdrbg[step_cursor]),
            "OpenSSL XDRBG-256 step {idx} mismatch"
        );
        step_cursor += 1;
    }

    let reseed_seed_lens = [32usize, 64, 70, 71, 72, 73, 135, 136, 137, 207, 208];
    let reseed_alpha_lens = [0usize, 1, 7, 39, 52, 71, 83, 84];
    let mut reseed_pairs = BTreeSet::new();
    for &rseed_len in &reseed_seed_lens {
        let rseed = deterministic_pattern(rseed_len, 0x55);
        for &ralpha_len in &reseed_alpha_lens {
            let ralpha = deterministic_pattern(ralpha_len, 0x56);
            drbg.reseed(&rseed, &ralpha).unwrap();
            let mut post_reseed = vec![0u8; 345];
            drbg.generate(&mut post_reseed, &ralpha).unwrap();
            assert_eq!(
                post_reseed,
                decode_hex(&exp_xdrbg[step_cursor]),
                "OpenSSL XDRBG-256 post-reseed mismatch (rseed_len={rseed_len}, ralpha_len={ralpha_len})"
            );
            assert!(reseed_pairs.insert((rseed.len(), ralpha.len())));
            step_cursor += 1;
        }
    }
    assert_reseed_matrix(&reseed_pairs, &reseed_seed_lens, &reseed_alpha_lens, 88);
    assert_eq!(step_cursor, exp_xdrbg.len());

    // 4. Verify Counter-Mode SHA3-512 EntropyAccumulator against OpenSSL across block boundaries
    let cond_lens = [63usize, 64, 65, 127, 128, 129];
    let exp_cond = extract_section("cond");
    assert_eq!(exp_cond.len(), cond_lens.len());
    let quorum = QuorumPolicy {
        min_healthy_sources: 2,
        require_physical_source: true,
    };

    for (&out_len, exp_hex) in cond_lens.iter().zip(exp_cond.iter()) {
        let mut src0 = MonitoredSource::with_standard_health(FixedPatternSource {
            id: "mock-os",
            kind: SourceKind::NonPhysical,
            h_mbit: 7_500,
            counter: 0x1234_5678_9ABC_DEF0,
        })
        .unwrap();
        let mut src1 = MonitoredSource::with_standard_health(FixedPatternSource {
            id: "mock-phys",
            kind: SourceKind::Physical,
            h_mbit: 6_000,
            counter: 0x0FED_CBA9_8765_4321,
        })
        .unwrap();
        let mut sources: [&mut dyn SeedSource; 2] = [&mut src0, &mut src1];
        let mut conditioned = vec![0u8; out_len];
        let credited = EntropyAccumulator::collect_conditioned_seed(
            &mut sources,
            768_000,
            quorum,
            b"s2-conditioner-conformance",
            &mut conditioned,
        )
        .unwrap();
        assert_eq!(credited, 864_000);
        assert_eq!(
            conditioned,
            decode_hex(exp_hex),
            "OpenSSL EntropyAccumulator mismatch at out_len={out_len}"
        );
    }
}
