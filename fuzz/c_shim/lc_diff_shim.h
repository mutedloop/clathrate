/* SPDX-FileCopyrightText: 2026 mutedloop */
/* SPDX-License-Identifier: Apache-2.0 */
#ifndef CLATHRATE_LC_DIFF_SHIM_H
#define CLATHRATE_LC_DIFF_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CLATHRATE_LC_SPONGE_SHA3_512 0u
#define CLATHRATE_LC_SPONGE_SHAKE256 1u
#define CLATHRATE_LC_SPONGE_SHAKE512 2u

/* Sized and 8-byte aligned to hold `struct lc_hash_ctx` without heap/mlock calls. */
typedef struct ClathrateLcSponge {
    uint64_t words[40];
    uint32_t kind;
} ClathrateLcSponge;

/* Sized and 8-byte aligned to hold `LC_XDRBG512_DRNG_CTX_SIZE` (and 256) in-place. */
typedef struct ClathrateLcXdrbg {
    uint64_t words[24];
    uint32_t strength;
} ClathrateLcXdrbg;

int clathrate_lc_sha3_512_oneshot(const uint8_t *in_ptr, size_t in_len, uint8_t out64[64]);
int clathrate_lc_shake256_oneshot(
    const uint8_t *in_ptr,
    size_t in_len,
    uint8_t *out_ptr,
    size_t out_len
);
int clathrate_lc_shake512_oneshot(
    const uint8_t *in_ptr,
    size_t in_len,
    uint8_t *out_ptr,
    size_t out_len
);

int clathrate_lc_sponge_init(ClathrateLcSponge *ctx, uint32_t kind);
void clathrate_lc_sponge_absorb(ClathrateLcSponge *ctx, const uint8_t *in_ptr, size_t in_len);
int clathrate_lc_sponge_squeeze(ClathrateLcSponge *ctx, uint8_t *out_ptr, size_t out_len);
void clathrate_lc_sponge_zero(ClathrateLcSponge *ctx);

int clathrate_lc_xdrbg256_init(ClathrateLcXdrbg *ctx);
int clathrate_lc_xdrbg512_init(ClathrateLcXdrbg *ctx);
int clathrate_lc_xdrbg_seed(
    ClathrateLcXdrbg *ctx,
    const uint8_t *seed,
    size_t seed_len,
    const uint8_t *alpha,
    size_t alpha_len
);
int clathrate_lc_xdrbg_generate(
    ClathrateLcXdrbg *ctx,
    const uint8_t *alpha,
    size_t alpha_len,
    uint8_t *out,
    size_t out_len
);
int clathrate_lc_xdrbg_export_v(const ClathrateLcXdrbg *ctx, uint8_t *out_v, size_t expected_len);
void clathrate_lc_xdrbg_zero(ClathrateLcXdrbg *ctx);

int clathrate_lc_err_einval(void);
int clathrate_lc_err_eopnotsupp(void);

#ifdef __cplusplus
}
#endif

#endif /* CLATHRATE_LC_DIFF_SHIM_H */
