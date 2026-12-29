// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

#include "clathrate.h"

#include <array>
#include <cstdint>
#include <iostream>

int main() {
    std::array<std::uint8_t, 32> bytes{};
    const auto status = clathrate_fill(bytes.data(), bytes.size());
    if (status != CLATHRATE_OK) {
        std::cerr << "clathrate_fill failed: " << status << '\n';
        return 1;
    }
    std::cout << "Generated " << bytes.size() << " bytes.\n";
    return 0;
}
