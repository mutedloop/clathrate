/* SPDX-FileCopyrightText: 2026 mutedloop */
/* SPDX-License-Identifier: Apache-2.0
 *
 * Valgrind Memcheck ("Timecop") constant-time secret-poisoning C harness
 * and reusable client-request shim (`-DCLATHRATE_TIMECOP_HOOKS_ONLY`).
 *
 * Marks `alpha` secret input (`CLATHRATE_MAX_ALPHA_BYTES` = 84 B) as
 * `VALGRIND_MAKE_MEM_UNDEFINED` across handle `reseed`, multi-chunk `generate`,
 * prediction-resistant `generate_pr`, typed `u64`/`f64_01` extraction, global
 * pool `fill_with_alpha` / `fill_pr`, and tainted handle `clathrate_free`
 * zeroization for both `XDRBG-256` (`SHAKE256`) and `XDRBG-512` (`SHAKE512`).
 *
 * Companion raw-frame `EntropyAccumulator` (`Sha3_512`) and `Xdrbg256`/`Xdrbg512`
 * `instantiate` + `reseed` + `generate` tainting lives in
 * `clathrate-ffi/tests/valgrind_timecop_conditioning.rs`, which links the C
 * client-request helpers below under Valgrind Memcheck (`--error-exitcode=1`).
 */

#include "clathrate.h"
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

void clathrate_timecop_mark_undefined(void *ptr, size_t len) {
    if (ptr != NULL && len > 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(ptr, len);
    }
}

void clathrate_timecop_mark_defined(const void *ptr, size_t len) {
    if (ptr != NULL && len > 0) {
        VALGRIND_MAKE_MEM_DEFINED((void *)(uintptr_t)ptr, len);
    }
}

uint32_t clathrate_timecop_running_on_valgrind(void) {
    return (uint32_t)RUNNING_ON_VALGRIND;
}

#ifndef CLATHRATE_TIMECOP_HOOKS_ONLY

static void assert_ok_declassified(int32_t rc) {
    clathrate_timecop_mark_defined(&rc, sizeof(rc));
    assert(rc == CLATHRATE_OK);
}

int main(void) {
    uint8_t secret_alpha[CLATHRATE_MAX_ALPHA_BYTES];
    uint8_t out256[700] = {0}; /* > 2 * MAX_CHUNK (344 B) */
    uint8_t out512[700] = {0}; /* > 2 * MAX_CHUNK (304 B) */
    uint8_t out_pool[700] = {0};
    uint64_t word64 = 0;
    double unit_f64 = 0.0;
    ClathrateHandle *h256 = NULL;
    ClathrateHandle *h512 = NULL;
    const char *req_vg = getenv("CLATHRATE_REQUIRE_VALGRIND");

    if (req_vg != NULL && strcmp(req_vg, "1") == 0) {
        assert(clathrate_timecop_running_on_valgrind() > 0);
    }

    memset(secret_alpha, 0x42, sizeof(secret_alpha));

    assert(clathrate_new(CLATHRATE_STRENGTH_256, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE, &h256) == CLATHRATE_OK);
    assert(clathrate_new(CLATHRATE_STRENGTH_512, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE, &h512) == CLATHRATE_OK);

    /* Poison full 84-byte alpha so reseed, sponge lanes, and V become secret-tainted. */
    clathrate_timecop_mark_undefined(secret_alpha, sizeof(secret_alpha));

    /* 1. Explicit handle reseed mixing poisoned personalization/additional input. */
    assert_ok_declassified(clathrate_handle_reseed(h256, secret_alpha, sizeof(secret_alpha)));
    assert_ok_declassified(clathrate_handle_reseed(h512, secret_alpha, sizeof(secret_alpha)));

    /* 2. Multi-chunk generate (> 2 * MAX_CHUNK) with poisoned state V and poisoned alpha. */
    assert_ok_declassified(clathrate_generate(h256, out256, sizeof(out256), secret_alpha, sizeof(secret_alpha)));
    assert_ok_declassified(clathrate_generate(h512, out512, sizeof(out512), secret_alpha, sizeof(secret_alpha)));

    /* 3. Prediction-resistant generate_pr (live conditioned reseed + multi-chunk squeeze). */
    assert_ok_declassified(clathrate_generate_pr(h256, out256, sizeof(out256), secret_alpha, 32));
    assert_ok_declassified(clathrate_generate_pr(h512, out512, sizeof(out512), secret_alpha, 32));

    /* 4. Branchless typed u64 and dyadic 53-bit IEEE-754 [0, 1) conversion on tainted handles. */
    assert_ok_declassified(clathrate_handle_u64(h256, &word64));
    clathrate_timecop_mark_defined(&word64, sizeof(word64));
    assert_ok_declassified(clathrate_handle_f64_01(h256, &unit_f64));
    clathrate_timecop_mark_defined(&unit_f64, sizeof(unit_f64));
    assert(unit_f64 >= 0.0 && unit_f64 < 1.0);

    assert_ok_declassified(clathrate_handle_u64(h512, &word64));
    clathrate_timecop_mark_defined(&word64, sizeof(word64));
    assert_ok_declassified(clathrate_handle_f64_01(h512, &unit_f64));
    clathrate_timecop_mark_defined(&unit_f64, sizeof(unit_f64));
    assert(unit_f64 >= 0.0 && unit_f64 < 1.0);

    /* 5. Global sharded pool fill_with_alpha + fill_pr with poisoned alpha, then clean reseed. */
    assert_ok_declassified(clathrate_fill_with_alpha(out_pool, sizeof(out_pool), secret_alpha, sizeof(secret_alpha)));
    assert_ok_declassified(clathrate_fill_pr(out_pool, sizeof(out_pool), secret_alpha, 48));
    assert_ok_declassified(clathrate_reseed());

    /* 6. Destroy handles while internal VaultedDrbg state V is still UNDEFINED-tainted. */
    clathrate_free(h256);
    clathrate_free(h512);

    clathrate_timecop_mark_defined(out256, sizeof(out256));
    clathrate_timecop_mark_defined(out512, sizeof(out512));
    clathrate_timecop_mark_defined(out_pool, sizeof(out_pool));
    clathrate_timecop_mark_defined(secret_alpha, sizeof(secret_alpha));
    return 0;
}

#endif /* CLATHRATE_TIMECOP_HOOKS_ONLY */
