#include "evf_grid.h"

int a9clut_prepare_live_grid(const a9clut_bank_payload *bank,
                             uint32_t *dst, uint32_t capacity_words) {
    static const uint16_t base[8] = {0, 75, 135, 195, 243, 293, 333, 373};
    if (!bank || bank->has_grid > 1u) return -1;
    if (!bank->has_grid) return 0;
    if (!dst || ((uintptr_t)dst & 3u) || capacity_words < A9CLUT_GRID_WORDS) return -1;
    uintptr_t d = (uintptr_t)dst, b = (uintptr_t)bank;
    if (d >= b ? d-b < sizeof(*bank) : b-d < A9CLUT_GRID_WORDS * sizeof(*dst)) return -1;
    const int8_t *v = bank->live_grid;
    for (unsigned n = 0; n < sizeof(bank->live_grid); ++n)
        if (v[n] < -64 || v[n] > 63) return -1;
    for (unsigned k = 0; k < 5; ++k)
        for (unsigned i = 0; i < 9; ++i)
            for (unsigned j = 0; j < 9; ++j) {
                unsigned n = (k*9u + i)*9u + j;
                unsigned pi = i & 1u, pj = j & 1u;
                unsigned group = ((k & 1u) << 2) | (pi << 1) | pj;
                unsigned index = base[group] + ((k/2u)*(5u-pi) + i/2u)*(5u-pj) + j/2u;
                uint32_t hi = (uint32_t)v[n] & 127u;
                uint32_t mid = (uint32_t)v[n+A9CLUT_GRID_WORDS] & 127u;
                uint32_t lo = (uint32_t)v[n+2u*A9CLUT_GRID_WORDS] & 127u;
                dst[index] = (hi << 22) | (mid << 12) | (lo << 2);
            }
    return 1;
}
