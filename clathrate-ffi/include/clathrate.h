/* SPDX-FileCopyrightText: 2026 mutedloop */
/* SPDX-License-Identifier: Apache-2.0 */
#ifndef CLATHRATE_H
#define CLATHRATE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status and error codes returned by clathrate_* functions */
#define CLATHRATE_OK                   ((int32_t)0)
#define CLATHRATE_ERR_NULL_PTR         ((int32_t)-1)
#define CLATHRATE_ERR_INVALID_ARG      ((int32_t)-2)
#define CLATHRATE_ERR_ALPHA_TOO_LONG   ((int32_t)-3)
#define CLATHRATE_ERR_PAGE_ALLOC       ((int32_t)-4)
#define CLATHRATE_ERR_ENTROPY_HEALTH   ((int32_t)-5)
#define CLATHRATE_ERR_DRBG_STATE       ((int32_t)-6)
#define CLATHRATE_ERR_POISONED         ((int32_t)-7)
#define CLATHRATE_ERR_PANIC            ((int32_t)-8)

/* Maximum additional-input / personalization byte length (XDRBG limit) */
#define CLATHRATE_MAX_ALPHA_BYTES      ((size_t)84)

/* Security strength selection for clathrate_new() */
#define CLATHRATE_STRENGTH_256         ((uint32_t)256)
#define CLATHRATE_STRENGTH_512         ((uint32_t)512)

/* Memory-locking policy for clathrate_new() */
#define CLATHRATE_LOCK_BEST_EFFORT     ((uint32_t)0)
#define CLATHRATE_LOCK_STRICT          ((uint32_t)1)

/* Optional creation flags bitmask for clathrate_new() */
#define CLATHRATE_FLAG_NONE            ((uint32_t)0)
#define CLATHRATE_FLAG_STRICT_HYBRID   ((uint32_t)(1u << 0))

/* Opaque handle owning an isolated page-guarded XDRBG-256 or XDRBG-512 engine */
typedef struct ClathrateHandle ClathrateHandle;

/**
 * Fills `buf[0..len)` with random bytes from the experimental process-wide
 * 4-shard `ClathrateRbg256` pool (SP 800-90B monitored).
 * After a multithreaded fork, exec before using any Clathrate API.
 * Discard output on any error. Input and output buffers must not overlap.
 *
 * Returns `CLATHRATE_OK` (0) on success, or a negative `CLATHRATE_ERR_*` code.
 */
int32_t clathrate_fill(uint8_t *buf, size_t len);

/**
 * Fills `buf[0..len)` from the global pool while mixing explicit additional
 * input `alpha[0..alpha_len)` (`alpha_len <= 84`).
 */
int32_t clathrate_fill_with_alpha(
    uint8_t *buf,
    size_t len,
    const uint8_t *alpha,
    size_t alpha_len
);

/**
 * SP 800-90C RBG2 Prediction-Resistant fill: forces an immediate fresh-entropy
 * reseed from live sources before generating `buf[0..len)`.
 */
int32_t clathrate_fill_pr(
    uint8_t *buf,
    size_t len,
    const uint8_t *alpha,
    size_t alpha_len
);

/**
 * Reseeds active shards sequentially, not atomically across the pool.
 */
int32_t clathrate_reseed(void);

/**
 * Allocates and instantiates an isolated `ClathrateHandle` (`256` or `512` bits).
 * Caller owns `*out_handle` and must release it with `clathrate_free()`.
 * Serialize all use of a handle, including destruction.
 */
int32_t clathrate_new(
    uint32_t strength_bits,
    uint32_t lock_policy,
    uint32_t flags,
    ClathrateHandle **out_handle
);

/**
 * Generates `buf[0..len)` from `handle` with optional `alpha[0..alpha_len)`.
 */
int32_t clathrate_generate(
    ClathrateHandle *handle,
    uint8_t *buf,
    size_t len,
    const uint8_t *alpha,
    size_t alpha_len
);

/**
 * Prediction-resistant generate on `handle`: reseeds from live entropy sources
 * immediately before squeezing `buf[0..len)`.
 */
int32_t clathrate_generate_pr(
    ClathrateHandle *handle,
    uint8_t *buf,
    size_t len,
    const uint8_t *alpha,
    size_t alpha_len
);

/**
 * Explicitly reseeds `handle` with optional personalization `alpha[0..alpha_len)`.
 */
int32_t clathrate_handle_reseed(
    ClathrateHandle *handle,
    const uint8_t *alpha,
    size_t alpha_len
);

/**
 * Zeroizes, unlocks, and unmaps `handle`. Safe no-op if `handle == NULL`.
 */
void clathrate_free(ClathrateHandle *handle);

/**
 * Fail-closed callback compatible with `liboqs`'s
 * `OQS_randombytes_custom_algorithm(void (*)(uint8_t *, size_t))`.
 *
 * Calls `abort()` immediately if `random_array == NULL` (when `bytes_to_read > 0`)
 * or if an unrecoverable entropy/health failure occurs, ensuring PQC keygen
 * buffers are never left uninitialized.
 */
void clathrate_oqs_randombytes(uint8_t *random_array, size_t bytes_to_read);

/* =========================================================================
 * Typed & Unbiased RNG Interface (Checked + Direct-Return arc4random-style)
 * ========================================================================= */

/** Writes a random `uint32_t` to `*out` from the global pool. */
int32_t clathrate_u32(uint32_t *out);

/** Writes a random `uint64_t` to `*out` from the global pool. */
int32_t clathrate_u64(uint64_t *out);

/**
 * Writes a modulo-bias-free `uint32_t` in `[0, upper_bound)` to `*out`.
 * Returns `CLATHRATE_ERR_INVALID_ARG` if `upper_bound == 0`.
 */
int32_t clathrate_uniform_u32(uint32_t upper_bound, uint32_t *out);

/**
 * Writes a modulo-bias-free `uint64_t` in `[0, upper_bound)` to `*out`.
 * Returns `CLATHRATE_ERR_INVALID_ARG` if `upper_bound == 0`.
 */
int32_t clathrate_uniform_u64(uint64_t upper_bound, uint64_t *out);

/** Writes a uniform 53-bit IEEE-754 `double` in `[0.0, 1.0)` to `*out`. */
int32_t clathrate_f64_01(double *out);

/** Handle-based typed & unbiased RNG helpers. */
int32_t clathrate_handle_u64(ClathrateHandle *handle, uint64_t *out);
int32_t clathrate_handle_uniform_u64(
    ClathrateHandle *handle,
    uint64_t upper_bound,
    uint64_t *out
);
int32_t clathrate_handle_f64_01(ClathrateHandle *handle, double *out);

/**
 * Fail-closed direct-return RNG helpers (`arc4random(3)` / `arc4random_uniform(3)` style).
 * Abort the process on unrecoverable OS/SP 800-90B health failure.
 * `clathrate_rng_uniform_*` returns `0` immediately when `upper_bound < 2`.
 */
uint32_t clathrate_rng_u32(void);
uint64_t clathrate_rng_u64(void);
uint32_t clathrate_rng_uniform_u32(uint32_t upper_bound);
uint64_t clathrate_rng_uniform_u64(uint64_t upper_bound);
double clathrate_rng_f64_01(void);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* CLATHRATE_H */
