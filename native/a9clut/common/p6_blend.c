#include "p6_blend.h"
#include "look_gamma.h"
#include "cache_common.h"
#include <stddef.h>

static int16_t rd_i16(const uint8_t *p) {
    return (int16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static void wr_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static int16_t blend_i16(int16_t base_v, int16_t cust_v, uint32_t s) {
    int32_t num = (int32_t)base_v * (int32_t)(100u - s) + (int32_t)cust_v * (int32_t)s;
    int32_t v = (num >= 0) ? ((num + 50) / 100) : ((num - 50) / 100);
    /* A rounded convex combination cannot exceed its input range. CC1
     * admits -32768; validated Block13 matrix terms start at -32767. */
    return (int16_t)v;
}

static int8_t blend_i8_zero(int8_t cust_v, uint32_t s) {
    int32_t num = (int32_t)cust_v * (int32_t)s;
    int32_t v = (num >= 0) ? ((num + 50) / 100) : ((num - 50) / 100);
    if (v < -64) v = -64;
    if (v >  63) v =  63;
    return (int8_t)v;
}

int32_t a9clut_p3_validate(const uint8_t *env, uint32_t env_bytes) {
    if (!env) return A9CLUT_ST_BAD_ARG;
    if (env_bytes != A9CLUT_P3_BASE_BYTES && env_bytes != A9CLUT_P3_FULL_BYTES)
        return A9CLUT_ST_FORMAT;
    a9clut_p3_header h;
    cache_copy(&h, env, (uint32_t)sizeof(h));
    if (h.magic != A9CLUT_P3_MAGIC || h.engine_abi != P4_JSON_ENGINE_ABI)
        return A9CLUT_ST_FORMAT;
    if (h.total_bytes != env_bytes ||
        h.photo_bytes != A9CLUT_P3_PHOTO_BYTES ||
        h.live_bytes  != A9CLUT_P3_LIVE_BYTES)
        return A9CLUT_ST_FORMAT;
    uint32_t has_grid = (h.flags & A9CLUT_P3_FLAG_HAS_GRID) ? 1u : 0u;
    if (has_grid && (h.grid_bytes != A9CLUT_P3_GRID_BYTES || env_bytes != A9CLUT_P3_FULL_BYTES))
        return A9CLUT_ST_FORMAT;
    if (!has_grid && (h.grid_bytes != 0u || env_bytes != A9CLUT_P3_BASE_BYTES))
        return A9CLUT_ST_FORMAT;
    uint32_t hc = ~cache_crc_update(~0u, env, (uint32_t)offsetof(a9clut_p3_header, header_crc32));
    if (hc != h.header_crc32) return A9CLUT_ST_CRC;
    uint32_t pc = ~cache_crc_update(~0u, env + A9CLUT_P3_HDR_BYTES, env_bytes - A9CLUT_P3_HDR_BYTES);
    if (pc != h.payload_crc32) return A9CLUT_ST_CRC;
    return A9CLUT_ST_OK;
}

void a9clut_compute_effective_adj(const int16_t defaults[8], const int16_t delta[8],
                                  int16_t out_adj[8]) {
    static const int16_t LO[8] = { -9, -9, -9, 0, -9, 0, 1, 0 };
    static const int16_t HI[8] = {  9,  9,  9, 9,  9, 9, 5, 9 };
    for (uint32_t i = 0; i < 8u; i++) {
        int32_t v = (int32_t)defaults[i] + (delta ? (int32_t)delta[i] : 0);
        if (v < LO[i]) v = LO[i];
        if (v > HI[i]) v = HI[i];
        out_adj[i] = (int16_t)v;
    }
}

/* Mix the fixed ST curve and authored curve at the authored knot locations.
 * At a shared knot only the strength blend is needed. Between ST knots keep
 * the fractional ordinate through the blend, rounding the output only once.
 * The split quotient avoids both 64-bit division and dy*dx overflow on ARM. */
static uint32_t mix_gamma_knot(uint32_t lo, uint32_t hi, uint32_t dx, uint32_t span,
                               uint32_t target, uint32_t s) {
    uint32_t y = lo, rem = 0;
    if (dx == span) y = hi;
    else if (dx && lo != hi) {
        uint32_t dy = hi - lo;
        uint32_t a = (dy % span) * dx; /* < 32768^2 */
        y += (dy / span) * dx + a / span;
        rem = a % span;
    }
    uint32_t n = y * (100u-s) + target*s;
    if (!rem) return (n+50u)/100u;
    return n/100u + (((n%100u)+50u)*span + rem*(100u-s))/(100u*span);
}

static void mix_gamma_grids(const uint8_t *src, const uint32_t *ys, const uint8_t *base_div,
                            uint32_t strength, uint8_t *dst) {
    unsigned bi = 0, i = 0;
    uint32_t start = 0;
    wr_u32(dst, 0); /* both curves start at zero */
    for (unsigned seg = 0; seg < 12; ++seg) {
        uint32_t width = look_gamma_widths[seg], step = width >> src[516+seg];
        uint32_t bs = width >> base_div[seg], count = 1u << src[516+seg];
        for (uint32_t k = 1; k <= count; ++k) {
            uint32_t rel = k * step;
            if (start + rel == 65536u) --rel;
            uint32_t j = (rel-1u) / bs;  /* interval ending at, or containing, this knot */
            uint32_t span = bs;
            if (start + (j+1u)*bs == 65536u) --span;
            ++i;
            wr_u32(dst + 4*i, mix_gamma_knot(ys[bi+j], ys[bi+j+1u], rel-j*bs, span,
                                              look_gamma_word(src+4*i), strength));
        }
        start += width;
        bi += 1u << base_div[seg];
    }
}

static void materialize_gamma_rec(const uint8_t src572[572],
                                  const uint32_t base_y[129],
                                  const uint8_t base_div[12],
                                  uint32_t strength,
                                  uint8_t dst576[576]) {
    cache_copy(dst576, src572, 572u);
    if (strength < 100u && base_y != NULL) {
        if (cache_equal(base_div, src572 + 516, 12u)) {
            for (unsigned i = 0; i < 129; ++i) {
                uint32_t y = (base_y[i] * (100u-strength) + look_gamma_word(src572+4*i) * strength + 50u) / 100u;
                wr_u32(dst576 + 4*i, y);
            }
        } else {
            mix_gamma_grids(src572, base_y, base_div, strength, dst576);
        }
        cache_copy(dst576 + 0x220, dst576 + 512, 4);
    }
    /* Mandatory A9M3 adaptation: 0x483A0A actively reads [gamma_rec + 0x23C] (stock = 2) */
    wr_u32(dst576 + 0x23Cu, A9CLUT_CP_GAMMA_TAIL_VALUE);
}

int32_t a9clut_materialize_bank(const uint8_t *env, uint32_t env_bytes,
                                const a9clut_st_baseline *base,
                                uint16_t strength,
                                a9clut_bank_payload *out) {
    if (!out || !p6_strength_valid(strength)) return A9CLUT_ST_BAD_ARG;
    if (strength < 100u && !base) return A9CLUT_ST_NOT_READY;
    int32_t rc = a9clut_p3_validate(env, env_bytes);
    if (rc != A9CLUT_ST_OK) return rc;

    const uint8_t *photo = env + A9CLUT_P3_PHOTO_OFF;
    const uint8_t *live  = env + A9CLUT_P3_LIVE_OFF;
    uint32_t has_grid    = (env_bytes == A9CLUT_P3_FULL_BYTES) ? 1u : 0u;

    /* Validate all eight records before changing any bytes of the destination.
     * A checksum protects the transfer, not the numeric contents of a curve. */
    for (unsigned c = 0; c < 8; ++c) {
        const uint8_t *src = c == 7 ? live + A9CLUT_BR_GAMMA_OFF : photo + A9CLUT_BR_GAMMA_OFF + c*572u;
        if (!look_gamma_valid(src, c == 7 ? 6u : c, c == 7)) return A9CLUT_ST_FORMAT;
        if (strength < 100u) {
            const uint32_t *y = c == 7 ? base->live_gamma_y : base->photo_gamma_y[c];
            const uint8_t *div = c == 7 ? base->live_divisions : base->photo_divisions[c];
            if (!look_gamma_grid_valid(div)) return A9CLUT_ST_BAD_ARG;
            if (y[0] || !y[128]) return A9CLUT_ST_BAD_ARG;
            for (unsigned i = 1; i < 129; ++i)
                if (y[i] < y[i-1] || y[i] > 0x3ffffu) return A9CLUT_ST_BAD_ARG;
        }
    }

    /* 1. CC1 coefficients (24 int16 per branch) */
    for (uint32_t i = 0; i < 24u; i++) {
        int16_t pc = rd_i16(photo + A9CLUT_BR_CC1_OFF + i * 2u);
        int16_t lc = rd_i16(live  + A9CLUT_BR_CC1_OFF + i * 2u);
        if (strength == 100u) {
            out->photo_cc1[i] = pc;
            out->live_cc1[i]  = lc;
        } else {
            out->photo_cc1[i] = blend_i16(base->photo_cc1[i], pc, strength);
            out->live_cc1[i]  = blend_i16(base->live_cc1[i],  lc, strength);
        }
    }

    /* 2. Block13 matrices (288 int16 per branch) */
    for (uint32_t i = 0; i < 288u; i++) {
        int16_t pm = rd_i16(photo + A9CLUT_BR_BLK13_OFF + i * 2u);
        int16_t lm = rd_i16(live  + A9CLUT_BR_BLK13_OFF + i * 2u);
        if (strength == 100u) {
            out->photo_blk13[i] = pm;
            out->live_blk13[i]  = lm;
        } else {
            out->photo_blk13[i] = blend_i16(base->photo_blk13[i], pm, strength);
            out->live_blk13[i]  = blend_i16(base->live_blk13[i],  lm, strength);
        }
    }

    /* 3. Gamma curves (7 photo + 1 live, each materialized to 576 B with +0x23C = 2) */
    for (uint32_t ctx = 0; ctx < 7u; ctx++) {
        materialize_gamma_rec(photo + A9CLUT_BR_GAMMA_OFF + ctx * 572u,
                              base ? base->photo_gamma_y[ctx] : NULL, base ? base->photo_divisions[ctx] : NULL,
                              strength, out->photo_gamma[ctx]);
    }
    materialize_gamma_rec(live + A9CLUT_BR_GAMMA_OFF,
                          base ? base->live_gamma_y : NULL, base ? base->live_divisions : NULL,
                          strength, out->live_gamma);

    /* 4. Optional 405-grid (blended toward zero grid) */
    out->has_grid = (uint8_t)has_grid;
    if (has_grid) {
        const int8_t *pg = (const int8_t *)(env + A9CLUT_P3_GRID_OFF);
        const int8_t *lg = (const int8_t *)(env + A9CLUT_P3_GRID_OFF + A9CLUT_P3_GRID_BRANCH_BYTES);
        for (uint32_t i = 0; i < A9CLUT_P3_GRID_BRANCH_BYTES; i++) {
            out->photo_grid[i] = (strength == 100u) ? pg[i] : blend_i8_zero(pg[i], strength);
            out->live_grid[i]  = (strength == 100u) ? lg[i] : blend_i8_zero(lg[i], strength);
        }
    } else {
        for (uint32_t i = 0; i < A9CLUT_P3_GRID_BRANCH_BYTES; i++) {
            out->photo_grid[i] = 0;
            out->live_grid[i]  = 0;
        }
    }

    out->strength = strength;
    out->pad = 0u;
    return A9CLUT_ST_OK;
}
