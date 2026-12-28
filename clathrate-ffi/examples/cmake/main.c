/* SPDX-FileCopyrightText: 2026 mutedloop */
/* SPDX-License-Identifier: Apache-2.0 */

#include "clathrate.h"

#include <stdio.h>

int main(void) {
    uint8_t bytes[32];
    int32_t status = clathrate_fill(bytes, sizeof bytes);
    if (status != CLATHRATE_OK) {
        fprintf(stderr, "clathrate_fill failed: %d\n", (int)status);
        return 1;
    }
    puts("Generated 32 bytes.");
    return 0;
}
