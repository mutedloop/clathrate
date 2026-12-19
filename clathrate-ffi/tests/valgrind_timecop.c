/* SPDX-FileCopyrightText: 2026 mutedloop */
/* SPDX-License-Identifier: Apache-2.0
 *
 * Valgrind Memcheck ("Timecop") constant-time secret-poisoning harness.
 * Marks `alpha` secret input as UNDEFINED before absorbing into both
 * XDRBG-256 (SHAKE256) and XDRBG-512 (SHAKE512) across multi-chunk outputs.
 * Any secret-dependent branch or table lookup inside Keccak-f[1600], XDRBG,
 * or Zeroize triggers a Valgrind Memcheck error (--error-exitcode=1).
 */

#include "clathrate.h"
#include <assert.h>
#include <stdint.h>
#include <valgrind/memcheck.h>

int main(void) {
    uint8_t secret_alpha[64] = {0x42};
    uint8_t out256[700] = {0}; /* > 2 * MAX_CHUNK (344 B) */
    uint8_t out512[700] = {0}; /* > 2 * MAX_CHUNK (304 B) */
    ClathrateHandle *h256 = NULL;
    ClathrateHandle *h512 = NULL;
    int32_t rc;

    assert(clathrate_new(CLATHRATE_STRENGTH_256, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE, &h256) == CLATHRATE_OK);
    assert(clathrate_new(CLATHRATE_STRENGTH_512, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE, &h512) == CLATHRATE_OK);

    /* Poison input alpha so the entire sponge state and V become secret-tainted */
    VALGRIND_MAKE_MEM_UNDEFINED(secret_alpha, sizeof(secret_alpha));

    rc = clathrate_generate(h256, out256, sizeof(out256), secret_alpha, sizeof(secret_alpha));
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    assert(rc == CLATHRATE_OK);

    rc = clathrate_generate(h512, out512, sizeof(out512), secret_alpha, sizeof(secret_alpha));
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    assert(rc == CLATHRATE_OK);

    VALGRIND_MAKE_MEM_DEFINED(out256, sizeof(out256));
    VALGRIND_MAKE_MEM_DEFINED(out512, sizeof(out512));
    VALGRIND_MAKE_MEM_DEFINED(secret_alpha, sizeof(secret_alpha));

    clathrate_free(h256);
    clathrate_free(h512);
    return 0;
}
