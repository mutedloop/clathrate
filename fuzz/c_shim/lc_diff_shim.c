/* SPDX-FileCopyrightText: 2026 mutedloop */
/* SPDX-License-Identifier: Apache-2.0 */

#include "lc_diff_shim.h"
#include "lc_sha3.h"
#include "lc_xdrbg.h"
#include <errno.h>
#include <string.h>

/* Satisfy `lc_rng_check` symbol in `drng/src/rng_api.c` without OS RNG seeding code. */
struct lc_rng_ctx *lc_seeded_rng = NULL;

/* Compile-time layout assertions guaranteeing our fixed-size Rust-FFI buffers fit leancrypto's contexts. */
typedef char clathrate_assert_sponge_size
    [(sizeof(((ClathrateLcSponge *)0)->words) >= sizeof(struct lc_hash_ctx)) ? 1 : -1];
typedef char clathrate_assert_xdrbg512_size
    [(sizeof(((ClathrateLcXdrbg *)0)->words) >= LC_XDRBG512_DRNG_CTX_SIZE) ? 1 : -1];
typedef char clathrate_assert_xdrbg256_size
    [(sizeof(((ClathrateLcXdrbg *)0)->words) >= LC_XDRBG256_DRNG_CTX_SIZE) ? 1 : -1];

static const uint8_t EMPTY_BYTE = 0;

static const uint8_t *non_null_ptr(const uint8_t *p) {
    return p != NULL ? p : &EMPTY_BYTE;
}

int clathrate_lc_sha3_512_oneshot(const uint8_t *in_ptr, size_t in_len, uint8_t out64[64]) {
    if (out64 == NULL) {
        return -EINVAL;
    }
    return lc_hash(lc_sha3_512, non_null_ptr(in_ptr), in_len, out64);
}

int clathrate_lc_shake256_oneshot(
    const uint8_t *in_ptr,
    size_t in_len,
    uint8_t *out_ptr,
    size_t out_len
) {
    uint8_t dummy = 0;
    uint8_t *dst = out_ptr != NULL ? out_ptr : &dummy;
    return lc_xof(lc_shake256, non_null_ptr(in_ptr), in_len, dst, out_len);
}

int clathrate_lc_shake512_oneshot(
    const uint8_t *in_ptr,
    size_t in_len,
    uint8_t *out_ptr,
    size_t out_len
) {
    uint8_t dummy = 0;
    uint8_t *dst = out_ptr != NULL ? out_ptr : &dummy;
    return lc_xof(lc_shake512, non_null_ptr(in_ptr), in_len, dst, out_len);
}

int clathrate_lc_sponge_init(ClathrateLcSponge *ctx, uint32_t kind) {
    const struct lc_hash *alg = NULL;
    struct lc_hash_ctx *hctx;

    if (ctx == NULL) {
        return -EINVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->kind = kind;

    switch (kind) {
    case CLATHRATE_LC_SPONGE_SHA3_512:
        alg = lc_sha3_512;
        break;
    case CLATHRATE_LC_SPONGE_SHAKE256:
        alg = lc_shake256;
        break;
    case CLATHRATE_LC_SPONGE_SHAKE512:
        alg = lc_shake512;
        break;
    default:
        return -EINVAL;
    }

    hctx = (struct lc_hash_ctx *)(void *)ctx->words;
    LC_HASH_SET_CTX(hctx, alg);
    lc_hash_zero(hctx);
    return lc_hash_init(hctx);
}

void clathrate_lc_sponge_absorb(ClathrateLcSponge *ctx, const uint8_t *in_ptr, size_t in_len) {
    struct lc_hash_ctx *hctx;
    if (ctx == NULL || in_len == 0) {
        return;
    }
    hctx = (struct lc_hash_ctx *)(void *)ctx->words;
    lc_hash_update(hctx, non_null_ptr(in_ptr), in_len);
}

int clathrate_lc_sponge_squeeze(ClathrateLcSponge *ctx, uint8_t *out_ptr, size_t out_len) {
    struct lc_hash_ctx *hctx;
    uint8_t dummy = 0;
    uint8_t *dst = out_ptr != NULL ? out_ptr : &dummy;

    if (ctx == NULL) {
        return -EINVAL;
    }
    hctx = (struct lc_hash_ctx *)(void *)ctx->words;

    if (ctx->kind == CLATHRATE_LC_SPONGE_SHA3_512) {
        if (out_len != 64 || out_ptr == NULL) {
            return -EINVAL;
        }
        lc_hash_final(hctx, out_ptr);
        return 0;
    }

    int rc = lc_hash_set_digestsize(hctx, out_len);
    if (rc != 0) {
        return rc;
    }
    lc_hash_final(hctx, dst);
    return 0;
}

void clathrate_lc_sponge_zero(ClathrateLcSponge *ctx) {
    if (ctx == NULL) {
        return;
    }
    struct lc_hash_ctx *hctx = (struct lc_hash_ctx *)(void *)ctx->words;
    lc_hash_zero(hctx);
}

static struct lc_rng_ctx *rebind_rng_ctx(ClathrateLcXdrbg *ctx) {
    struct lc_rng_ctx *rctx = (struct lc_rng_ctx *)(void *)ctx->words;
    rctx->rng_state = LC_ALIGN_PTR_8(
        (uint8_t *)rctx + sizeof(struct lc_rng_ctx),
        LC_ALIGNMENT_MASK(1)
    );
    return rctx;
}

int clathrate_lc_xdrbg256_init(ClathrateLcXdrbg *ctx) {
    if (ctx == NULL) {
        return -EINVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->strength = 256;
    struct lc_rng_ctx *rctx = (struct lc_rng_ctx *)(void *)ctx->words;
    LC_XDRBG256_RNG_CTX(rctx);
    return 0;
}

int clathrate_lc_xdrbg512_init(ClathrateLcXdrbg *ctx) {
    if (ctx == NULL) {
        return -EINVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->strength = 512;
    struct lc_rng_ctx *rctx = (struct lc_rng_ctx *)(void *)ctx->words;
    LC_XDRBG512_RNG_CTX(rctx);
    return 0;
}

int clathrate_lc_xdrbg_seed(
    ClathrateLcXdrbg *ctx,
    const uint8_t *seed,
    size_t seed_len,
    const uint8_t *alpha,
    size_t alpha_len
) {
    if (ctx == NULL) {
        return -EINVAL;
    }
    struct lc_rng_ctx *rctx = rebind_rng_ctx(ctx);
    const uint8_t *s_ptr = seed_len > 0 ? non_null_ptr(seed) : NULL;
    const uint8_t *a_ptr = alpha_len > 0 ? non_null_ptr(alpha) : NULL;
    return lc_rng_seed(rctx, s_ptr, seed_len, a_ptr, alpha_len);
}

int clathrate_lc_xdrbg_generate(
    ClathrateLcXdrbg *ctx,
    const uint8_t *alpha,
    size_t alpha_len,
    uint8_t *out,
    size_t out_len
) {
    uint8_t dummy = 0;
    if (ctx == NULL) {
        return -EINVAL;
    }
    struct lc_rng_ctx *rctx = rebind_rng_ctx(ctx);
    const uint8_t *a_ptr = alpha_len > 0 ? non_null_ptr(alpha) : NULL;
    uint8_t *o_ptr = out != NULL ? out : &dummy;
    return lc_rng_generate(rctx, a_ptr, alpha_len, o_ptr, out_len);
}

int clathrate_lc_xdrbg_export_v(const ClathrateLcXdrbg *ctx, uint8_t *out_v, size_t expected_len) {
    if (ctx == NULL || out_v == NULL) {
        return -EINVAL;
    }
    size_t v_len = (ctx->strength == 256) ? LC_XDRBG256_DRNG_KEYSIZE
                 : (ctx->strength == 512) ? LC_XDRBG512_DRNG_KEYSIZE
                                          : 0;
    if (v_len == 0 || v_len != expected_len) {
        return -EINVAL;
    }
    const uint8_t *base = (const uint8_t *)(const void *)ctx->words;
    const struct lc_xdrbg_drng_state *st = (const struct lc_xdrbg_drng_state *)LC_ALIGN_PTR_8(
        (uintptr_t)(base + sizeof(struct lc_rng_ctx)),
        LC_ALIGNMENT_MASK(1)
    );
    if ((st->status & LC_XDRBG_DRNG_INITIALLY_SEEDED) == 0) {
        return -EOPNOTSUPP;
    }
    memcpy(out_v, st->v, v_len);
    return 0;
}

void clathrate_lc_xdrbg_zero(ClathrateLcXdrbg *ctx) {
    if (ctx == NULL) {
        return;
    }
    struct lc_rng_ctx *rctx = rebind_rng_ctx(ctx);
    lc_rng_zero(rctx);
}

int clathrate_lc_err_einval(void) {
    return -EINVAL;
}

int clathrate_lc_err_eopnotsupp(void) {
    return -EOPNOTSUPP;
}
