// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

//! Differential conformance and fuzzing oracle comparing `clathrate-core` against
//! C `smuellerdd/leancrypto` (`ae226383c45583ce0718c584a3cba69340ac4aad`).
//!
//! Exposes both safe Rust wrappers over the compiled C `leancrypto` primitives and the three
//! structured byte-driven differential entrypoints shared by `cargo-fuzz` (`fuzz_targets/*.rs`)
//! and deterministic `cargo test` (`tests/differential_conformance.rs`).

use clathrate_core::{
    MAX_ALPHA_BYTES, Sha3_512, Shake256, Shake512, Xdrbg256, Xdrbg512, XdrbgCore, XdrbgError,
};

pub const LC_SPONGE_SHA3_512: u32 = 0;
pub const LC_SPONGE_SHAKE256: u32 = 1;
pub const LC_SPONGE_SHAKE512: u32 = 2;

mod ffi {
    #[repr(C)]
    pub struct ClathrateLcSponge {
        pub words: [u64; 40],
        pub kind: u32,
    }

    #[repr(C)]
    pub struct ClathrateLcXdrbg {
        pub words: [u64; 24],
        pub strength: u32,
    }

    unsafe extern "C" {
        pub fn clathrate_lc_sha3_512_oneshot(
            in_ptr: *const u8,
            in_len: usize,
            out64: *mut u8,
        ) -> i32;
        pub fn clathrate_lc_shake256_oneshot(
            in_ptr: *const u8,
            in_len: usize,
            out_ptr: *mut u8,
            out_len: usize,
        ) -> i32;
        pub fn clathrate_lc_shake512_oneshot(
            in_ptr: *const u8,
            in_len: usize,
            out_ptr: *mut u8,
            out_len: usize,
        ) -> i32;

        pub fn clathrate_lc_sponge_init(ctx: *mut ClathrateLcSponge, kind: u32) -> i32;
        pub fn clathrate_lc_sponge_absorb(
            ctx: *mut ClathrateLcSponge,
            in_ptr: *const u8,
            in_len: usize,
        );
        pub fn clathrate_lc_sponge_squeeze(
            ctx: *mut ClathrateLcSponge,
            out_ptr: *mut u8,
            out_len: usize,
        ) -> i32;
        pub fn clathrate_lc_sponge_zero(ctx: *mut ClathrateLcSponge);

        pub fn clathrate_lc_xdrbg256_init(ctx: *mut ClathrateLcXdrbg) -> i32;
        pub fn clathrate_lc_xdrbg512_init(ctx: *mut ClathrateLcXdrbg) -> i32;
        pub fn clathrate_lc_xdrbg_seed(
            ctx: *mut ClathrateLcXdrbg,
            seed: *const u8,
            seed_len: usize,
            alpha: *const u8,
            alpha_len: usize,
        ) -> i32;
        pub fn clathrate_lc_xdrbg_generate(
            ctx: *mut ClathrateLcXdrbg,
            alpha: *const u8,
            alpha_len: usize,
            out: *mut u8,
            out_len: usize,
        ) -> i32;
        pub fn clathrate_lc_xdrbg_export_v(
            ctx: *const ClathrateLcXdrbg,
            out_v: *mut u8,
            expected_len: usize,
        ) -> i32;
        pub fn clathrate_lc_xdrbg_zero(ctx: *mut ClathrateLcXdrbg);
        pub fn clathrate_lc_err_einval() -> i32;
        pub fn clathrate_lc_err_eopnotsupp() -> i32;
    }
}

#[inline]
pub fn lc_err_einval() -> i32 {
    unsafe { ffi::clathrate_lc_err_einval() }
}

#[inline]
pub fn lc_err_eopnotsupp() -> i32 {
    unsafe { ffi::clathrate_lc_err_eopnotsupp() }
}

pub fn lc_sha3_512_oneshot(msg: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let rc =
        unsafe { ffi::clathrate_lc_sha3_512_oneshot(msg.as_ptr(), msg.len(), out.as_mut_ptr()) };
    assert_eq!(rc, 0, "lc_sha3_512 oneshot failed with rc={rc}");
    out
}

pub fn lc_shake256_oneshot(msg: &[u8], out: &mut [u8]) {
    let rc = unsafe {
        ffi::clathrate_lc_shake256_oneshot(msg.as_ptr(), msg.len(), out.as_mut_ptr(), out.len())
    };
    assert_eq!(rc, 0, "lc_shake256 oneshot failed with rc={rc}");
}

pub fn lc_shake512_oneshot(msg: &[u8], out: &mut [u8]) {
    let rc = unsafe {
        ffi::clathrate_lc_shake512_oneshot(msg.as_ptr(), msg.len(), out.as_mut_ptr(), out.len())
    };
    assert_eq!(rc, 0, "lc_shake512 oneshot failed with rc={rc}");
}

pub struct LcSponge {
    raw: ffi::ClathrateLcSponge,
}

impl LcSponge {
    pub fn new(kind: u32) -> Self {
        let mut raw = ffi::ClathrateLcSponge {
            words: [0u64; 40],
            kind: 0,
        };
        let rc = unsafe { ffi::clathrate_lc_sponge_init(&mut raw, kind) };
        assert_eq!(rc, 0, "clathrate_lc_sponge_init({kind}) failed: rc={rc}");
        Self { raw }
    }

    pub fn absorb(&mut self, data: &[u8]) {
        unsafe {
            ffi::clathrate_lc_sponge_absorb(&mut self.raw, data.as_ptr(), data.len());
        }
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        let rc =
            unsafe { ffi::clathrate_lc_sponge_squeeze(&mut self.raw, out.as_mut_ptr(), out.len()) };
        assert_eq!(rc, 0, "clathrate_lc_sponge_squeeze failed: rc={rc}");
    }
}

impl Drop for LcSponge {
    fn drop(&mut self) {
        unsafe {
            ffi::clathrate_lc_sponge_zero(&mut self.raw);
        }
    }
}

pub struct LcXdrbg<const STATE_LEN: usize> {
    raw: ffi::ClathrateLcXdrbg,
}

pub type LcXdrbg256 = LcXdrbg<64>;
pub type LcXdrbg512 = LcXdrbg<128>;

impl LcXdrbg256 {
    pub fn new_unseeded() -> Self {
        let mut raw = ffi::ClathrateLcXdrbg {
            words: [0u64; 24],
            strength: 0,
        };
        let rc = unsafe { ffi::clathrate_lc_xdrbg256_init(&mut raw) };
        assert_eq!(rc, 0, "lc_xdrbg256 init failed: rc={rc}");
        Self { raw }
    }
}

impl LcXdrbg512 {
    pub fn new_unseeded() -> Self {
        let mut raw = ffi::ClathrateLcXdrbg {
            words: [0u64; 24],
            strength: 0,
        };
        let rc = unsafe { ffi::clathrate_lc_xdrbg512_init(&mut raw) };
        assert_eq!(rc, 0, "lc_xdrbg512 init failed: rc={rc}");
        Self { raw }
    }
}

impl<const STATE_LEN: usize> LcXdrbg<STATE_LEN> {
    pub fn seed(&mut self, seed: &[u8], alpha: &[u8]) -> Result<(), i32> {
        let rc = unsafe {
            ffi::clathrate_lc_xdrbg_seed(
                &mut self.raw,
                seed.as_ptr(),
                seed.len(),
                alpha.as_ptr(),
                alpha.len(),
            )
        };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    pub fn generate(&mut self, dest: &mut [u8], alpha: &[u8]) -> Result<(), i32> {
        let rc = unsafe {
            ffi::clathrate_lc_xdrbg_generate(
                &mut self.raw,
                alpha.as_ptr(),
                alpha.len(),
                dest.as_mut_ptr(),
                dest.len(),
            )
        };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    pub fn export_v(&self) -> Result<[u8; STATE_LEN], i32> {
        let mut v = [0u8; STATE_LEN];
        let rc = unsafe { ffi::clathrate_lc_xdrbg_export_v(&self.raw, v.as_mut_ptr(), STATE_LEN) };
        if rc == 0 { Ok(v) } else { Err(rc) }
    }
}

impl<const STATE_LEN: usize> Drop for LcXdrbg<STATE_LEN> {
    fn drop(&mut self) {
        unsafe {
            ffi::clathrate_lc_xdrbg_zero(&mut self.raw);
        }
    }
}

struct ByteCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn next_u8(&mut self) -> u8 {
        if self.pos < self.buf.len() {
            let b = self.buf[self.pos];
            self.pos += 1;
            b
        } else {
            0
        }
    }

    fn next_u16(&mut self) -> u16 {
        let lo = self.next_u8() as u16;
        let hi = self.next_u8() as u16;
        lo | (hi << 8)
    }

    fn take_padded(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let avail = self.buf.len().saturating_sub(self.pos).min(len);
        if avail > 0 {
            out[..avail].copy_from_slice(&self.buf[self.pos..self.pos + avail]);
            self.pos += avail;
        }
        // Deterministically fill remaining tail if fuzz input is shorter than requested slice
        for (i, slot) in out[avail..].iter_mut().enumerate() {
            *slot = ((len.wrapping_mul(31).wrapping_add(i * 17)) & 0xFF) as u8;
        }
        out
    }
}

/// Target 1 (`sponges_chunked`):
/// Differentially tests `Sha3_512`, `Shake256`, and `Shake512` across arbitrary chunked
/// `absorb` schedules (including `0`-byte chunks and `72`/`136` B rate boundaries) and
/// arbitrary multi-call `squeeze` chunk schedules against C `leancrypto`.
pub fn fuzz_sponges_chunked(data: &[u8]) {
    let mut cur = ByteCursor::new(data);
    let n_absorb_chunks = (cur.next_u8() as usize) % 10;
    let n_squeeze_chunks = 1 + ((cur.next_u8() as usize) % 10);

    let mut absorb_chunks: Vec<Vec<u8>> = Vec::with_capacity(n_absorb_chunks);
    let mut full_msg: Vec<u8> = Vec::new();
    for _ in 0..n_absorb_chunks {
        let selector = cur.next_u8();
        let chunk_len = match selector % 8 {
            0 => 0,
            1 => 1,
            2 => 71 + ((selector as usize >> 3) % 3), // 71, 72, 73 (SHA3-512 / SHAKE512 rate)
            3 => 135 + ((selector as usize >> 3) % 3), // 135, 136, 137 (SHAKE256 rate)
            _ => (cur.next_u8() as usize) % 220,
        };
        if full_msg.len() + chunk_len > 1_200 {
            break;
        }
        let chunk = cur.take_padded(chunk_len);
        full_msg.extend_from_slice(&chunk);
        absorb_chunks.push(chunk);
    }

    let mut squeeze_lens: Vec<usize> = Vec::with_capacity(n_squeeze_chunks);
    let mut total_squeeze = 0usize;
    for _ in 0..n_squeeze_chunks {
        let selector = cur.next_u8();
        let sq_len = match selector % 8 {
            0 => 0,
            1 => 1,
            2 => 64,
            3 => 71 + ((selector as usize >> 3) % 3),
            4 => 135 + ((selector as usize >> 3) % 3),
            _ => (cur.next_u8() as usize) % 240,
        };
        if total_squeeze + sq_len > 1_200 {
            break;
        }
        total_squeeze += sq_len;
        squeeze_lens.push(sq_len);
    }

    // 1. SHA3-512: chunked Rust vs one-shot Rust vs chunked C leancrypto vs one-shot C leancrypto
    let mut cl_sha3 = Sha3_512::new();
    let mut lc_sha3 = LcSponge::new(LC_SPONGE_SHA3_512);
    for ch in &absorb_chunks {
        cl_sha3.update(ch);
        lc_sha3.absorb(ch);
    }
    let mut cl_sha3_out = [0u8; 64];
    let mut lc_sha3_out = [0u8; 64];
    cl_sha3.finalize_into(&mut cl_sha3_out);
    lc_sha3.squeeze(&mut lc_sha3_out);
    assert_eq!(cl_sha3_out, lc_sha3_out, "SHA3-512 streaming mismatch");
    assert_eq!(
        cl_sha3_out,
        Sha3_512::digest(&full_msg),
        "SHA3-512 Rust one-shot mismatch"
    );
    assert_eq!(
        cl_sha3_out,
        lc_sha3_512_oneshot(&full_msg),
        "SHA3-512 C one-shot mismatch"
    );

    // 2. SHAKE256: chunked absorb + multi-call chunked squeeze vs one-shot
    let mut cl_s256 = Shake256::new();
    let mut lc_s256 = LcSponge::new(LC_SPONGE_SHAKE256);
    for ch in &absorb_chunks {
        cl_s256.absorb(ch);
        lc_s256.absorb(ch);
    }
    let mut cl_s256_out = vec![0u8; total_squeeze];
    let mut lc_s256_out = vec![0u8; total_squeeze];
    let mut offset = 0usize;
    for &sq_len in &squeeze_lens {
        cl_s256.squeeze(&mut cl_s256_out[offset..offset + sq_len]);
        lc_s256.squeeze(&mut lc_s256_out[offset..offset + sq_len]);
        offset += sq_len;
    }
    assert_eq!(
        cl_s256_out, lc_s256_out,
        "SHAKE256 chunked absorb/squeeze mismatch"
    );
    let mut lc_s256_oneshot_out = vec![0u8; total_squeeze];
    lc_shake256_oneshot(&full_msg, &mut lc_s256_oneshot_out);
    assert_eq!(
        cl_s256_out, lc_s256_oneshot_out,
        "SHAKE256 one-shot mismatch"
    );

    // 3. SHAKE512 (non-FIPS leancrypto XOF backing Xdrbg512): chunked absorb + multi-call squeeze vs one-shot
    let mut cl_s512 = Shake512::new();
    let mut lc_s512 = LcSponge::new(LC_SPONGE_SHAKE512);
    for ch in &absorb_chunks {
        cl_s512.absorb(ch);
        lc_s512.absorb(ch);
    }
    let mut cl_s512_out = vec![0u8; total_squeeze];
    let mut lc_s512_out = vec![0u8; total_squeeze];
    offset = 0;
    for &sq_len in &squeeze_lens {
        cl_s512.squeeze(&mut cl_s512_out[offset..offset + sq_len]);
        lc_s512.squeeze(&mut lc_s512_out[offset..offset + sq_len]);
        offset += sq_len;
    }
    assert_eq!(
        cl_s512_out, lc_s512_out,
        "SHAKE512 chunked absorb/squeeze mismatch"
    );
    let mut lc_s512_oneshot_out = vec![0u8; total_squeeze];
    lc_shake512_oneshot(&full_msg, &mut lc_s512_oneshot_out);
    assert_eq!(
        cl_s512_out, lc_s512_oneshot_out,
        "SHAKE512 one-shot mismatch"
    );
}

/// Target 2 (`xdrbg_single_chunk`):
/// Differentially tests `Xdrbg256` and `Xdrbg512` `instantiate` -> `reseed` -> single-chunk
/// `generate` (`1 <= |dest| <= maxout`, `0 <= |alpha| <= 84`) byte-for-byte output parity,
/// subsequent-output stream equivalence, and unseeded / overlong `|alpha| > 84` error parity
/// against C `leancrypto`.
pub fn fuzz_xdrbg_single_chunk(data: &[u8]) {
    let mut cur = ByteCursor::new(data);
    let init_seed_len = (cur.next_u8() as usize) % 240;
    let init_alpha_len = (cur.next_u8() as usize) % (MAX_ALPHA_BYTES + 1);
    let init_seed = cur.take_padded(init_seed_len);
    let init_alpha = cur.take_padded(init_alpha_len);

    // Pre-decode up to 8 transcript steps so the generic helper runs identically on 256 and 512.
    let n_ops = 1 + ((cur.next_u8() as usize) % 8);
    let mut steps: Vec<(bool, Vec<u8>, Vec<u8>, usize)> = Vec::with_capacity(n_ops);
    for _ in 0..n_ops {
        let op = cur.next_u8();
        let alpha_len = (cur.next_u8() as usize) % (MAX_ALPHA_BYTES + 1);
        let alpha = cur.take_padded(alpha_len);
        if (op & 0x03) == 0 {
            let rseed_len = (cur.next_u8() as usize) % 240;
            let rseed = cur.take_padded(rseed_len);
            steps.push((true, rseed, alpha, 0));
        } else {
            let raw_len = cur.next_u16() as usize;
            steps.push((false, Vec::new(), alpha, raw_len));
        }
        if cur.is_empty() {
            break;
        }
    }

    run_single_chunk_transcript(
        Xdrbg256::new_unseeded(),
        LcXdrbg256::new_unseeded(),
        &init_seed,
        &init_alpha,
        &steps,
    );
    run_single_chunk_transcript(
        Xdrbg512::new_unseeded(),
        LcXdrbg512::new_unseeded(),
        &init_seed,
        &init_alpha,
        &steps,
    );
}

fn run_single_chunk_transcript<
    const RATE: usize,
    const STATE_LEN: usize,
    const MAX_CHUNK: usize,
    const MIN_INIT: usize,
    const MIN_RESEED: usize,
>(
    mut cl: XdrbgCore<RATE, STATE_LEN, MAX_CHUNK, MIN_INIT, MIN_RESEED>,
    mut lc: LcXdrbg<STATE_LEN>,
    init_seed: &[u8],
    init_alpha: &[u8],
    steps: &[(bool, Vec<u8>, Vec<u8>, usize)],
) {
    let mut probe = [0u8; 16];
    assert_eq!(
        cl.generate(&mut probe, &[]),
        Err(XdrbgError::NotInstantiated)
    );
    assert_eq!(cl.reseed(init_seed, &[]), Err(XdrbgError::NotInstantiated));
    assert_eq!(lc.generate(&mut probe, &[]), Err(lc_err_eopnotsupp()));
    assert_eq!(lc.export_v(), Err(lc_err_eopnotsupp()));

    let overlong_alpha = [0xAAu8; MAX_ALPHA_BYTES + 1];
    assert!(matches!(
        cl.instantiate_unchecked(init_seed, &overlong_alpha),
        Err(XdrbgError::AlphaTooLong { .. })
    ));
    assert_eq!(lc.seed(init_seed, &overlong_alpha), Err(lc_err_einval()));

    if init_seed.len() >= MIN_INIT {
        cl.instantiate(init_seed, init_alpha).unwrap();
    } else {
        assert!(matches!(
            cl.instantiate(init_seed, init_alpha),
            Err(XdrbgError::SeedTooShort { .. })
        ));
        cl.instantiate_unchecked(init_seed, init_alpha).unwrap();
    }
    lc.seed(init_seed, init_alpha).unwrap();

    // Post-instantiation overlong alpha must also fail with `-EINVAL` on both `reseed` and `generate`.
    assert!(matches!(
        cl.reseed_unchecked(init_seed, &overlong_alpha),
        Err(XdrbgError::AlphaTooLong { .. })
    ));
    assert_eq!(lc.seed(init_seed, &overlong_alpha), Err(lc_err_einval()));
    assert!(matches!(
        cl.generate(&mut probe, &overlong_alpha),
        Err(XdrbgError::AlphaTooLong { .. })
    ));
    assert_eq!(
        lc.generate(&mut probe, &overlong_alpha),
        Err(lc_err_einval())
    );

    for (is_reseed, rseed, alpha, raw_len) in steps {
        if *is_reseed {
            if rseed.len() >= MIN_RESEED {
                cl.reseed(rseed, alpha).unwrap();
            } else {
                assert!(matches!(
                    cl.reseed(rseed, alpha),
                    Err(XdrbgError::SeedTooShort { .. })
                ));
                cl.reseed_unchecked(rseed, alpha).unwrap();
            }
            lc.seed(rseed, alpha).unwrap();
        } else {
            let out_len = 1 + (*raw_len % MAX_CHUNK);
            let mut out_cl = vec![0u8; out_len];
            let mut out_lc = vec![0u8; out_len];
            cl.generate(&mut out_cl, alpha).unwrap();
            lc.generate(&mut out_lc, alpha).unwrap();
            assert_eq!(
                out_cl, out_lc,
                "single-chunk generate mismatch (|V|={STATE_LEN})"
            );
        }
    }

    // `XdrbgCore::v` is private by design; verify post-transcript state equivalence via a
    // subsequent `STATE_LEN`-byte squeeze (`alpha = b""`).
    let mut fin_cl = [0u8; STATE_LEN];
    let mut fin_lc = [0u8; STATE_LEN];
    cl.generate(&mut fin_cl, &[]).unwrap();
    lc.generate(&mut fin_lc, &[]).unwrap();
    assert_eq!(
        fin_cl, fin_lc,
        "post-transcript follow-up output mismatch (|V|={STATE_LEN})"
    );
}

/// Target 3 (`xdrbg_multichunk_alpha`):
/// Explicitly characterizes multi-chunk `generate` (`|dest| > maxout`) between `clathrate-core`
/// and C `leancrypto` for both `Xdrbg256` (`maxout = 344`) and `Xdrbg512` (`maxout = 304`):
/// - When `|alpha| == 0`: exact byte-for-byte output parity across all chunks and identical
///   subsequent draws (`generate(&mut probe, b"")`).
/// - When `1 <= |alpha| <= 84`:
///   1. Exact byte-for-byte match on chunk `0` (`[..maxout]`),
///   2. Exact byte-for-byte match (and follow-up draw parity) between `clathrate.generate(dest, alpha)`
///      and decomposed C `leancrypto` calls `(chunk_0, alpha)` followed by `(chunk_i, b"")`,
///   3. Exact byte-for-byte match (and follow-up draw parity) between C `leancrypto`
///      `lc_rng_generate(dest, alpha)` and decomposed `clathrate` calls repeating `(chunk_i, alpha)`
///      on every sub-chunk, and
///   4. Divergence between C `leancrypto` `state->v` (`export_v`) and post-call follow-up draws
///      across the two multi-chunk conventions.
pub fn fuzz_xdrbg_multichunk_alpha(data: &[u8]) {
    let mut cur = ByteCursor::new(data);
    let seed_len = 96 + ((cur.next_u8() as usize) % 128);
    let init_alpha_len = (cur.next_u8() as usize) % (MAX_ALPHA_BYTES + 1);
    let extra_bytes = 1 + ((cur.next_u16() as usize) % 720); // guarantees |dest| > maxout
    let non_empty_alpha_len = 1 + ((cur.next_u8() as usize) % MAX_ALPHA_BYTES); // 1..=84

    let seed = cur.take_padded(seed_len);
    let init_alpha = cur.take_padded(init_alpha_len);
    let alpha = cur.take_padded(non_empty_alpha_len);

    check_multichunk_alpha_variant(
        Xdrbg256::new_unseeded,
        LcXdrbg256::new_unseeded,
        &seed,
        &init_alpha,
        &alpha,
        extra_bytes,
    );
    check_multichunk_alpha_variant(
        Xdrbg512::new_unseeded,
        LcXdrbg512::new_unseeded,
        &seed,
        &init_alpha,
        &alpha,
        extra_bytes,
    );
}

fn check_multichunk_alpha_variant<
    const RATE: usize,
    const STATE_LEN: usize,
    const MAX_CHUNK: usize,
    const MIN_INIT: usize,
    const MIN_RESEED: usize,
>(
    make_cl: fn() -> XdrbgCore<RATE, STATE_LEN, MAX_CHUNK, MIN_INIT, MIN_RESEED>,
    make_lc: fn() -> LcXdrbg<STATE_LEN>,
    seed: &[u8],
    init_alpha: &[u8],
    alpha: &[u8],
    extra_bytes: usize,
) {
    let dest_len = MAX_CHUNK + extra_bytes;

    // Case A: |alpha| == 0 -> exact multi-chunk output & subsequent-draw parity
    {
        let mut cl = make_cl();
        let mut lc = make_lc();
        cl.instantiate(seed, init_alpha).unwrap();
        lc.seed(seed, init_alpha).unwrap();

        let mut out_cl = vec![0u8; dest_len];
        let mut out_lc = vec![0u8; dest_len];
        cl.generate(&mut out_cl, &[]).unwrap();
        lc.generate(&mut out_lc, &[]).unwrap();
        assert_eq!(
            out_cl, out_lc,
            "multi-chunk empty-alpha mismatch (|V|={STATE_LEN})"
        );

        let mut next_cl = [0u8; STATE_LEN];
        let mut next_lc = [0u8; STATE_LEN];
        cl.generate(&mut next_cl, &[]).unwrap();
        lc.generate(&mut next_lc, &[]).unwrap();
        assert_eq!(
            next_cl, next_lc,
            "post-multi-chunk empty-alpha follow-up mismatch (|V|={STATE_LEN})"
        );
    }

    // Case B: 1 <= |alpha| <= 84 -> chunk 0 matches; continuation follows documented decomposition
    {
        let mut cl_mono = make_cl();
        let mut cl_rep = make_cl();
        let mut lc_mono = make_lc();
        let mut lc_chunk0_only = make_lc();

        cl_mono.instantiate(seed, init_alpha).unwrap();
        cl_rep.instantiate(seed, init_alpha).unwrap();
        lc_mono.seed(seed, init_alpha).unwrap();
        lc_chunk0_only.seed(seed, init_alpha).unwrap();

        let mut out_cl_mono = vec![0u8; dest_len];
        let mut out_lc_mono = vec![0u8; dest_len];
        cl_mono.generate(&mut out_cl_mono, alpha).unwrap();
        lc_mono.generate(&mut out_lc_mono, alpha).unwrap();

        let mut out_lc_chunk0_only = vec![0u8; dest_len];
        for (idx, chunk) in out_lc_chunk0_only.chunks_mut(MAX_CHUNK).enumerate() {
            let ca = if idx == 0 { alpha } else { &[] };
            lc_chunk0_only.generate(chunk, ca).unwrap();
        }

        let mut out_cl_rep = vec![0u8; dest_len];
        for chunk in out_cl_rep.chunks_mut(MAX_CHUNK) {
            cl_rep.generate(chunk, alpha).unwrap();
        }

        assert_eq!(&out_cl_mono[..MAX_CHUNK], &out_lc_mono[..MAX_CHUNK]);
        assert_eq!(out_cl_mono, out_lc_chunk0_only);
        assert_eq!(out_lc_mono, out_cl_rep);

        let v_lc_mono = lc_mono.export_v().unwrap();
        let v_lc_c0 = lc_chunk0_only.export_v().unwrap();
        assert_ne!(
            v_lc_mono, v_lc_c0,
            "C leancrypto V must diverge across conventions"
        );

        let mut p_cl_mono = [0u8; STATE_LEN];
        let mut p_lc_c0 = [0u8; STATE_LEN];
        let mut p_cl_rep = [0u8; STATE_LEN];
        let mut p_lc_mono = [0u8; STATE_LEN];
        cl_mono.generate(&mut p_cl_mono, &[]).unwrap();
        lc_chunk0_only.generate(&mut p_lc_c0, &[]).unwrap();
        cl_rep.generate(&mut p_cl_rep, &[]).unwrap();
        lc_mono.generate(&mut p_lc_mono, &[]).unwrap();
        assert_eq!(p_cl_mono, p_lc_c0);
        assert_eq!(p_cl_rep, p_lc_mono);
        assert_ne!(p_cl_mono, p_lc_mono);
    }
}
