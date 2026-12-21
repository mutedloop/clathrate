// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

//! Deterministic & PRNG-driven differential conformance tests executing compiled C
//! `smuellerdd/leancrypto` (`ae226383c45583ce0718c584a3cba69340ac4aad`) side-by-side
//! with `clathrate-core` on stable Rust (`cargo test --manifest-path fuzz/Cargo.toml`).

use clathrate_core::{
    MAX_ALPHA_BYTES, Sha3_512, Shake256, Shake512, Xdrbg256, Xdrbg512, XdrbgCore, XdrbgError,
};
use clathrate_fuzz::{
    LC_SPONGE_SHA3_512, LC_SPONGE_SHAKE256, LC_SPONGE_SHAKE512, LcSponge, LcXdrbg256, LcXdrbg512,
    fuzz_sponges_chunked, fuzz_xdrbg_multichunk_alpha, fuzz_xdrbg_single_chunk, lc_err_einval,
    lc_err_eopnotsupp, lc_sha3_512_oneshot, lc_shake256_oneshot, lc_shake512_oneshot,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let w = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
    }
}

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(29)) ^ ((i >> 3) as u8))
        .collect()
}

#[test]
fn sponge_rate_boundaries_and_arbitrary_chunking_match_leancrypto() {
    let msg_lens = [
        0usize, 1, 2, 71, 72, 73, 135, 136, 137, 143, 144, 145, 200, 271, 272, 273, 409,
    ];
    let out_lens = [
        0usize, 1, 31, 64, 71, 72, 73, 128, 135, 136, 137, 271, 272, 273, 304, 305, 344, 345, 512,
    ];
    let step_sizes = [1usize, 7, 13, 71, 72, 73, 135, 136, 137];

    for &mlen in &msg_lens {
        let msg = pattern_bytes(mlen, 0x37);
        assert_eq!(Sha3_512::digest(&msg), lc_sha3_512_oneshot(&msg));

        for &olen in &out_lens {
            let mut cl256 = Shake256::new();
            cl256.absorb(&msg);
            let mut out_cl256 = vec![0u8; olen];
            cl256.squeeze(&mut out_cl256);
            let mut out_lc256 = vec![0u8; olen];
            lc_shake256_oneshot(&msg, &mut out_lc256);
            assert_eq!(
                out_cl256, out_lc256,
                "SHAKE256 mismatch at mlen={mlen}, olen={olen}"
            );

            let mut cl512 = Shake512::new();
            cl512.absorb(&msg);
            let mut out_cl512 = vec![0u8; olen];
            cl512.squeeze(&mut out_cl512);
            let mut out_lc512 = vec![0u8; olen];
            lc_shake512_oneshot(&msg, &mut out_lc512);
            assert_eq!(
                out_cl512, out_lc512,
                "SHAKE512 mismatch at mlen={mlen}, olen={olen}"
            );
        }
    }

    // Verify arbitrary streaming step sizes across all 3 sponges
    let long_msg = pattern_bytes(420, 0x91);
    for &a_step in &step_sizes {
        let mut cl_h = Sha3_512::new();
        let mut lc_h = LcSponge::new(LC_SPONGE_SHA3_512);
        for ch in long_msg.chunks(a_step) {
            cl_h.update(&[]);
            cl_h.update(ch);
            lc_h.absorb(&[]);
            lc_h.absorb(ch);
        }
        let mut d_cl = [0u8; 64];
        let mut d_lc = [0u8; 64];
        cl_h.finalize_into(&mut d_cl);
        lc_h.squeeze(&mut d_lc);
        assert_eq!(d_cl, d_lc);

        for &s_step in &step_sizes {
            let mut cl256 = Shake256::new();
            let mut lc256 = LcSponge::new(LC_SPONGE_SHAKE256);
            let mut cl512 = Shake512::new();
            let mut lc512 = LcSponge::new(LC_SPONGE_SHAKE512);
            for ch in long_msg.chunks(a_step) {
                cl256.absorb(ch);
                lc256.absorb(ch);
                cl512.absorb(ch);
                lc512.absorb(ch);
            }

            let mut o_cl256 = [0u8; 450];
            let mut o_lc256 = [0u8; 450];
            let mut o_cl512 = [0u8; 450];
            let mut o_lc512 = [0u8; 450];
            for (c_chunk, l_chunk) in o_cl256.chunks_mut(s_step).zip(o_lc256.chunks_mut(s_step)) {
                cl256.squeeze(&mut []);
                lc256.squeeze(&mut []);
                cl256.squeeze(c_chunk);
                lc256.squeeze(l_chunk);
            }
            for (c_chunk, l_chunk) in o_cl512.chunks_mut(s_step).zip(o_lc512.chunks_mut(s_step)) {
                cl512.squeeze(&mut []);
                lc512.squeeze(&mut []);
                cl512.squeeze(c_chunk);
                lc512.squeeze(l_chunk);
            }
            assert_eq!(o_cl256, o_lc256);
            assert_eq!(o_cl512, o_lc512);
        }
    }
}

#[test]
fn xdrbg256_and_xdrbg512_cartesian_lifecycle_parity_against_leancrypto() {
    let seed_lens_256 = [0usize, 9, 48, 64, 71, 72, 73, 135, 136, 137, 208];
    let seed_lens_512 = [0usize, 9, 96, 128, 143, 144, 145, 215, 216, 217];
    let alpha_lens = [0usize, 1, 15, 16, 39, 52, 71, 72, 83, 84];
    let single_out_256 = [1usize, 16, 64, 72, 136, 208, 343, 344];
    let single_out_512 = [1usize, 16, 64, 72, 128, 160, 303, 304];

    for &slen in &seed_lens_256 {
        let seed = pattern_bytes(slen, 0x11);
        for &alen in &alpha_lens {
            let alpha = pattern_bytes(alen, 0x22);
            let mut cl = Xdrbg256::new_unseeded();
            let mut lc = LcXdrbg256::new_unseeded();
            cl.instantiate_unchecked(&seed, &alpha).unwrap();
            lc.seed(&seed, &alpha).unwrap();

            let rseed = pattern_bytes(64, 0x33 ^ (alen as u8));
            let ralpha = pattern_bytes(MAX_ALPHA_BYTES - alen, 0x44);
            cl.reseed(&rseed, &ralpha).unwrap();
            lc.seed(&rseed, &ralpha).unwrap();

            for &olen in &single_out_256 {
                let mut o_cl = vec![0u8; olen];
                let mut o_lc = vec![0u8; olen];
                cl.generate(&mut o_cl, &alpha).unwrap();
                lc.generate(&mut o_lc, &alpha).unwrap();
                assert_eq!(
                    o_cl, o_lc,
                    "Xdrbg256 mismatch at slen={slen}, alen={alen}, olen={olen}"
                );
            }
        }
    }

    for &slen in &seed_lens_512 {
        let seed = pattern_bytes(slen, 0x55);
        for &alen in &alpha_lens {
            let alpha = pattern_bytes(alen, 0x66);
            let mut cl = Xdrbg512::new_unseeded();
            let mut lc = LcXdrbg512::new_unseeded();
            cl.instantiate_unchecked(&seed, &alpha).unwrap();
            lc.seed(&seed, &alpha).unwrap();

            let rseed = pattern_bytes(96, 0x77 ^ (alen as u8));
            let ralpha = pattern_bytes(MAX_ALPHA_BYTES - alen, 0x88);
            cl.reseed(&rseed, &ralpha).unwrap();
            lc.seed(&rseed, &ralpha).unwrap();

            for &olen in &single_out_512 {
                let mut o_cl = vec![0u8; olen];
                let mut o_lc = vec![0u8; olen];
                cl.generate(&mut o_cl, &alpha).unwrap();
                lc.generate(&mut o_lc, &alpha).unwrap();
                assert_eq!(
                    o_cl, o_lc,
                    "Xdrbg512 mismatch at slen={slen}, alen={alen}, olen={olen}"
                );
            }
        }
    }
}

#[test]
fn xdrbg_multichunk_alpha_and_zero_length_generate_characterization() {
    let seed = pattern_bytes(128, 0xA5);

    // 1. Multi-chunk (`|dest| > maxout`) across exact chunk boundaries:
    //    - `|alpha| == 0` -> exact byte-for-byte match across all chunks & follow-up draws.
    //    - `1 <= |alpha| <= 84` -> chunk 0 matches; continuation chunks diverge because
    //      clathrate passes `&[]` on continuation chunks while leancrypto repeats `alpha`.
    for &alen in &[0usize, 1, 32, 83, 84] {
        let alpha = pattern_bytes(alen, 0x5A);

        for &len256 in &[345usize, 688, 689, 1_033] {
            let mut cl = Xdrbg256::new_unseeded();
            let mut lc = LcXdrbg256::new_unseeded();
            cl.instantiate(&seed, &[]).unwrap();
            lc.seed(&seed, &[]).unwrap();

            let mut out_cl = vec![0u8; len256];
            let mut out_lc = vec![0u8; len256];
            cl.generate(&mut out_cl, &alpha).unwrap();
            lc.generate(&mut out_lc, &alpha).unwrap();

            if alen == 0 {
                assert_eq!(out_cl, out_lc);
            } else {
                assert_eq!(&out_cl[..344], &out_lc[..344]);
                assert_ne!(lc.export_v().unwrap(), {
                    let mut lc_c0 = LcXdrbg256::new_unseeded();
                    lc_c0.seed(&seed, &[]).unwrap();
                    let mut decomp = vec![0u8; len256];
                    for (i, ch) in decomp.chunks_mut(344).enumerate() {
                        lc_c0
                            .generate(ch, if i == 0 { &alpha } else { &[] })
                            .unwrap();
                    }
                    assert_eq!(out_cl, decomp);
                    lc_c0.export_v().unwrap()
                });
            }
        }

        for &len512 in &[305usize, 608, 609, 913] {
            let mut cl = Xdrbg512::new_unseeded();
            let mut lc = LcXdrbg512::new_unseeded();
            cl.instantiate(&seed, &[]).unwrap();
            lc.seed(&seed, &[]).unwrap();

            let mut out_cl = vec![0u8; len512];
            let mut out_lc = vec![0u8; len512];
            cl.generate(&mut out_cl, &alpha).unwrap();
            lc.generate(&mut out_lc, &alpha).unwrap();

            if alen == 0 {
                assert_eq!(out_cl, out_lc);
            } else {
                assert_eq!(&out_cl[..304], &out_lc[..304]);
                assert_ne!(lc.export_v().unwrap(), {
                    let mut lc_c0 = LcXdrbg512::new_unseeded();
                    lc_c0.seed(&seed, &[]).unwrap();
                    let mut decomp = vec![0u8; len512];
                    for (i, ch) in decomp.chunks_mut(304).enumerate() {
                        lc_c0
                            .generate(ch, if i == 0 { &alpha } else { &[] })
                            .unwrap();
                    }
                    assert_eq!(out_cl, decomp);
                    lc_c0.export_v().unwrap()
                });
            }
        }
    }

    // 2. Empirical C `leancrypto` findings verified across BOTH XDRBG-256 and XDRBG-512:
    //    (a) Overlong `alphalen in {85, 86, 255}` fails on both `lc_rng_seed` and
    //        `lc_rng_generate` (matching `clathrate-core` `Err(XdrbgError::AlphaTooLong)`).
    //    (b) `lc_rng_generate(..., outlen = 0)` skips `while (outlen)` without ratcheting `V`,
    //        whereas `clathrate-core` `generate(&mut [], alpha)` performs ToSC 2024 Algorithm 2's
    //        `l = 0` state ratchet `V <- XOF(V' || alpha || encode(2, |alpha|), |V|)`.
    fn verify_zero_len_and_overlong_alpha<
        const RATE: usize,
        const STATE_LEN: usize,
        const MAX_CHUNK: usize,
        const MIN_INIT: usize,
        const MIN_RESEED: usize,
    >(
        mut cl: XdrbgCore<RATE, STATE_LEN, MAX_CHUNK, MIN_INIT, MIN_RESEED>,
        mut lc: clathrate_fuzz::LcXdrbg<STATE_LEN>,
        sponge_kind: u32,
        seed: &[u8],
    ) {
        let mut dummy = [0xEEu8; 16];
        assert_eq!(lc.generate(&mut dummy, &[]), Err(lc_err_eopnotsupp()));
        assert_eq!(lc.export_v(), Err(lc_err_eopnotsupp()));

        cl.instantiate(seed, &[]).unwrap();
        lc.seed(seed, &[]).unwrap();

        for bad_len in [85usize, 86, 255] {
            let bad_alpha = vec![0x42u8; bad_len];
            assert!(matches!(
                cl.reseed_unchecked(seed, &bad_alpha),
                Err(XdrbgError::AlphaTooLong { .. })
            ));
            assert_eq!(lc.seed(seed, &bad_alpha), Err(lc_err_einval()));
            assert!(matches!(
                cl.generate(&mut dummy, &bad_alpha),
                Err(XdrbgError::AlphaTooLong { .. })
            ));
            assert_eq!(lc.generate(&mut dummy, &bad_alpha), Err(lc_err_einval()));
        }

        let v_before = lc.export_v().unwrap();
        lc.generate(&mut [], b"ratchet-context").unwrap();
        assert_eq!(
            lc.export_v().unwrap(),
            v_before,
            "leancrypto xdrbg.c `while (outlen)` leaves state->v unchanged when outlen == 0"
        );

        cl.generate(&mut [], b"ratchet-context").unwrap();
        let mut expected_v_after_ratchet = [0u8; STATE_LEN];
        let mut xof = LcSponge::new(sponge_kind);
        xof.absorb(&v_before);
        xof.absorb(b"ratchet-context");
        xof.absorb(&[2 * 85 + (b"ratchet-context".len() as u8)]);
        xof.squeeze(&mut expected_v_after_ratchet);

        let mut actual_next = [0u8; STATE_LEN];
        cl.generate(&mut actual_next, &[]).unwrap();
        let mut step2 = LcSponge::new(sponge_kind);
        step2.absorb(&expected_v_after_ratchet);
        step2.absorb(&[2 * 85]);
        let mut discard_v = [0u8; STATE_LEN];
        let mut expected_next = [0u8; STATE_LEN];
        step2.squeeze(&mut discard_v);
        step2.squeeze(&mut expected_next);
        assert_eq!(actual_next, expected_next);
    }

    verify_zero_len_and_overlong_alpha(
        Xdrbg256::new_unseeded(),
        LcXdrbg256::new_unseeded(),
        LC_SPONGE_SHAKE256,
        &seed,
    );
    verify_zero_len_and_overlong_alpha(
        Xdrbg512::new_unseeded(),
        LcXdrbg512::new_unseeded(),
        LC_SPONGE_SHAKE512,
        &seed,
    );
}

#[test]
fn structured_fuzz_entrypoints_pass_2000_deterministic_seeds() {
    let mut rng = SplitMix64(0xC1A7_42A7_E5F2_0005);
    let mut input = vec![0u8; 1_024];

    for round in 0..2_000usize {
        let len = round % (input.len() + 1);
        rng.fill(&mut input[..len]);
        fuzz_sponges_chunked(&input[..len]);
        fuzz_xdrbg_single_chunk(&input[..len]);
        fuzz_xdrbg_multichunk_alpha(&input[..len]);
    }
}
