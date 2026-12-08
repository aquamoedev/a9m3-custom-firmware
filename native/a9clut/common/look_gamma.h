#ifndef A9CLUT_LOOK_GAMMA_H
#define A9CLUT_LOOK_GAMMA_H
#include <stdint.h>

/* The AP JSON reader and CP bank materializer accept the same 572-byte
 * record. The variable endpoint is the only non-template control word. */
static inline uint32_t look_gamma_word(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static const uint16_t look_gamma_widths[12] = {32,32,64,128,256,512,1024,2048,4096,8192,16384,32768};
static inline int look_gamma_grid_valid(const uint8_t div[12]) {
    unsigned intervals = 0;
    for (unsigned i = 0; i < 12; ++i) {
        unsigned exponent = div[i];
        if (exponent > 15 || (look_gamma_widths[i] >> exponent) == 0) return 0;
        intervals += 1u << exponent;
    }
    return intervals == 128;
}
static inline int look_gamma_valid(const uint8_t *rec, unsigned ctx, int live) {
    if (!look_gamma_grid_valid(rec + 516) || ctx > 6 || (live && ctx != 6)) return 0;
    const uint8_t *meta = rec + 528;
    for (unsigned i = 0; i < 44; ++i) {
        if (i >= 16 && i < 20) continue; /* Y[128] repeated at 0x220 */
        if (i == 11) {
            if (live ? meta[i] != 0x32 : (meta[i] != 0x30 && meta[i] != 0x31)) return 0;
        } else {
            unsigned expected = i == 8 ? 0x10u : i == 10 ? 1u : i == 12 ? (ctx == 6 ? 6u : 3u) : 0u;
            if (meta[i] != expected) return 0;
        }
    }
    uint32_t prev = 0;
    for (unsigned i = 0; i < 129; ++i) {
        uint32_t y = look_gamma_word(rec + 4*i);
        if (y > 0x3ffff || y < prev || (!i && y)) return 0;
        prev = y;
    }
    return prev && prev == look_gamma_word(rec + 0x220);
}
#endif
