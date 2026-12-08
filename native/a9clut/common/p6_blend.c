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
    return (int8_t)blend_i16(0, cust_v, s);
}

static int cc1_endpoint_valid(int32_t b, int32_t delta) {
    int32_t endpoint = b + delta;
    return endpoint >= INT16_MIN && endpoint <= INT16_MAX;
}

static int32_t cc1_inputs(const uint8_t *src, const int16_t *base) {
    for (unsigned i = 0; i < 8; ++i) {
        int16_t b = rd_i16(src + 2*i);
        for (unsigned j = i + 8; j < 24; j += 8) {
            if (!cc1_endpoint_valid(b, rd_i16(src + 2*j))) return A9CLUT_ST_FORMAT;
            if (base && !cc1_endpoint_valid(base[i], base[j])) return A9CLUT_ST_BAD_ARG;
        }
    }
    return A9CLUT_ST_OK;
}

static void materialize_cc1(const uint8_t *src, const int16_t *base, uint16_t strength,
                            int16_t dest[24]) {
    for (unsigned i = 0; i < 8; ++i) {
        int16_t b = rd_i16(src + 2*i);
        if (base) b = blend_i16(base[i], b, strength);
        dest[i] = b;
        for (unsigned j = i + 8; j < 24; j += 8) {
            int32_t delta = rd_i16(src + 2*j);
            if (base) {
                delta = blend_i16(base[j], (int16_t)delta, strength);
                /* The exact endpoint is a convex combination of valid sums.
                 * Each rounding error is at most 1/2, so a sum that exceeds
                 * an integer bound must cross it by 1 with both errors at
                 * their same-sign limit. Keep the shared B and resolve only
                 * the offending delta's tie the other way. */
                if (b + delta > INT16_MAX) --delta;
                else if (b + delta < INT16_MIN) ++delta;
            }
            dest[j] = (int16_t)delta;
        }
    }
}

/* Production A7M4 input must expand as signed halfwords for all D in
 * [1024,2048]. For a pair of terms the diagonal entry is D + p + q. */
enum { MIN_PAIR_SUM = INT16_MIN - 1024, MAX_PAIR_SUM = INT16_MAX - 2048 };

int a9clut_mix_raw_cc1(int16_t out[24], const int16_t factory[24],
                         const int16_t authored[24], uint16_t strength) {
    if (!out || !factory || !authored || strength < 10 || strength > 100 || strength % 10)
        return 0;
    const uint8_t *src = (const uint8_t *)authored;
    if (cc1_inputs(src, factory) != A9CLUT_ST_OK) return 0;
    materialize_cc1(src, factory, strength, out);
    return 1;
}

#ifdef A9CLUT_PHOTO_TASKS
int a9clut_mix_photo_cc1(int16_t out[24], const int16_t factory[24],
                         const int16_t authored[24], uint16_t strength) {
    return a9clut_mix_raw_cc1(out,factory,authored,strength);
}
#endif

static int matrix_pair_valid(int32_t p, int32_t q) {
    return p != INT16_MIN && q != INT16_MIN &&
           p+q >= MIN_PAIR_SUM && p+q <= MAX_PAIR_SUM;
}

/* The only out-of-range rounded convex sum is a one-unit tie. */
static inline int32_t rounded_matrix_q(int32_t p, int32_t q) {
    if (p+q > MAX_PAIR_SUM) return q-1;
    if (p+q < MIN_PAIR_SUM) return q+1;
    return q;
}

int a9clut_mix_observed_matrix(int16_t out[27], const int16_t observed[27],
                               const int16_t authored[288], const uint16_t d[3],
                               unsigned group, uint16_t strength) {
    if (!out || !observed || !authored || !d || group>15 || !p6_strength_valid(strength)) return 0;
    int16_t result[27];
    for (unsigned e=0;e<3;e++) for(unsigned r=0;r<3;r++) {
        unsigned base=9*e+3*r,c1=(r==0),c2=1+(r!=2),ai=(16*e+group)*6+2*r;
        int p=-(int)observed[base+c1],q=-(int)observed[base+c2];
        if(p<INT16_MIN || p>INT16_MAX || q<INT16_MIN || q>INT16_MAX ||
           observed[base+r]!=(int16_t)(d[r]+p+q) || !matrix_pair_valid(authored[ai],authored[ai+1]))return 0;
        p=blend_i16((int16_t)p,authored[ai],strength);
        q=rounded_matrix_q(p,blend_i16((int16_t)q,authored[ai+1],strength));
        int diagonal=d[r]+p+q;
        if(p==INT16_MIN || q==INT16_MIN || diagonal<INT16_MIN || diagonal>INT16_MAX)return 0;
        result[base+r]=(int16_t)diagonal;result[base+c1]=(int16_t)-p;result[base+c2]=(int16_t)-q;
    }
    for(unsigned i=0;i<27;i++)out[i]=result[i];
    return 1;
}

static int32_t matrix_inputs(const uint8_t *src, const int16_t *base) {
    for (unsigned i = 0; i < 288; i += 2) {
        if (!matrix_pair_valid(rd_i16(src+2*i), rd_i16(src+2*i+2)))
            return A9CLUT_ST_FORMAT;
        if (base && !matrix_pair_valid(base[i], base[i+1]))
            return A9CLUT_ST_BAD_ARG;
    }
    return A9CLUT_ST_OK;
}

static void materialize_matrix(const uint8_t *src, const int16_t *base, uint16_t strength,
                               int16_t dest[288], uint16_t domain[3][2]) {
    for (unsigned c = 0; c < 3; ++c) {
        domain[c][0] = 0;
        domain[c][1] = UINT16_MAX;
    }
    for (unsigned i = 0; i < 288; i += 2) {
        int32_t p = rd_i16(src+2*i), q = rd_i16(src+2*i+2);
        if (base) {
            p = blend_i16(base[i], (int16_t)p, strength);
            q = blend_i16(base[i+1], (int16_t)q, strength);
            /* The exact convex sum is in range. Crossing an integer boundary
             * by one is only possible when both terms round a half away from
             * zero at the limit. Resolve the second tie the other way. */
            q = rounded_matrix_q(p,q);
        }
        dest[i] = (int16_t)p;
        dest[i+1] = (int16_t)q;
        unsigned c = (i/2u) % 3u;
        int32_t lo = INT16_MIN-p-q, hi = INT16_MAX-p-q;
        if (lo > domain[c][0]) domain[c][0] = (uint16_t)lo;
        if (hi < domain[c][1]) domain[c][1] = (uint16_t)hi;
    }
}

#ifdef A9CLUT_PHOTO_TASKS
int a9clut_mix_photo_matrix(const int16_t *factory, unsigned terms, const int16_t author[288],
                            const uint16_t d[3], unsigned group, uint16_t strength,
                            const int16_t observed[27], int16_t out[27]) {
    if (!factory || (terms!=288 && terms!=18) || !author || !d || !observed || !out || group>=16 ||
        strength<10 || strength>100 || strength%10) return 0;
    int16_t result[27];
    for (unsigned endpoint=0; endpoint<3; ++endpoint) {
        for (unsigned g=0; g<16; ++g) {
            for (unsigned row=0; row<3; ++row) {
                unsigned i=(16*endpoint+g)*6+2*row;
                unsigned fi=terms==288 ? i : endpoint*6+2*row;
                int32_t p=factory[fi], q=factory[fi+1];
                if (!matrix_pair_valid(p,q)) return 0;
                /* Each row has two off-diagonals, in ascending column order. */
                unsigned j=endpoint*9+row*3;
                unsigned c1=(row==0), c2=1+(row!=2);
                if (g==group && (observed[j+c1]!=-p || observed[j+c2]!=-q ||
                    observed[j+row]!=(int32_t)d[row]+p+q)) return 0;
                p=blend_i16((int16_t)p,author[i],strength);
                q=rounded_matrix_q(p,blend_i16((int16_t)q,author[i+1],strength));
                int32_t diag=(int32_t)d[row]+p+q;
                /* The same diagonal must represent the entire mixed family. */
                if (diag<INT16_MIN || diag>INT16_MAX) return 0;
                if (g==group) {
                    result[j+c1]=(int16_t)-p; result[j+c2]=(int16_t)-q;
                    result[j+row]=(int16_t)diag;
                }
            }
        }
    }
    cache_copy(out,result,sizeof(result));
    return 1;
}
#endif

int a9clut_expand_matrix(const a9clut_bank_payload *bp, uint32_t live, uint32_t group,
                         const uint16_t d[3], int16_t out[27]) {
    if (!bp || !d || !out || live > 1u || group >= 16u) return 0;
    for (unsigned c = 0; c < 3; ++c)
        if (d[c] < bp->matrix_domain[live][c][0] || d[c] > bp->matrix_domain[live][c][1])
            return 0;
    const int16_t *family = live ? bp->live_blk13 : bp->photo_blk13;
    for (unsigned e = 0; e < 3; ++e) {
        const int16_t *t = family + (e * 16u + group) * 6u;
        int16_t *m = out + e * 9u;
        m[0] = (int16_t)(d[0]+t[0]+t[1]); m[1] = -t[0]; m[2] = -t[1];
        m[3] = -t[2]; m[4] = (int16_t)(d[1]+t[2]+t[3]); m[5] = -t[3];
        m[6] = -t[4]; m[7] = -t[5]; m[8] = (int16_t)(d[2]+t[4]+t[5]);
    }
    return 1;
}

#ifdef A9CLUT_EVF_MATRIX_FAMILY
int a9clut_build_live_matrix_groups(const a9clut_bank_payload *bp, const int16_t *factory,
                                    unsigned terms, const uint16_t d[3], int16_t groups[16][27]) {
    if (!bp || !d || !groups || (terms!=288 && terms!=18) ||
        bp->strength<10 || bp->strength>100 || bp->strength%10) return 0;
    if (!bp->deferred_strength) {
        for (unsigned g=0;g<16;g++)
            if (!a9clut_expand_matrix(bp,1,g,d,groups[g])) return 0;
        return 1;
    }
    if (!factory || bp->strength==100) return 0;
    for (unsigned e=0;e<3;e++) for (unsigned g=0;g<16;g++) for (unsigned r=0;r<3;r++) {
        unsigned i=(16*e+g)*6+2*r, j=terms==288 ? i : 6*e+2*r;
        int32_t p=factory[j], q=factory[j+1];
        if (!matrix_pair_valid(p,q) || d[r]+p+q<INT16_MIN || d[r]+p+q>INT16_MAX) return 0;
        p=blend_i16((int16_t)p,bp->live_blk13[i],bp->strength);
        q=rounded_matrix_q(p,blend_i16((int16_t)q,bp->live_blk13[i+1],bp->strength));
        int32_t diag=d[r]+p+q;
        if (diag<INT16_MIN || diag>INT16_MAX) return 0;
        int16_t *row=&groups[g][9*e+3*r];
        row[r]=(int16_t)diag;
        row[r==0]=(int16_t)-p;
        row[1+(r!=2)]=(int16_t)-q;
    }
    return 1;
}
#endif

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

void a9clut_still_adj(const int16_t defaults[8], const p6_settings *settings,
                      int16_t out_adj[8]) {
    static const int16_t factory_st[8] = {0,0,0,0,0,4,3,1};
    a9clut_compute_effective_adj(defaults, settings->delta, out_adj);
    if (settings->strength != 100u)
        for (unsigned i=0; i<8; ++i)
            out_adj[i] = blend_i16(factory_st[i], out_adj[i], settings->strength);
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

/* A fixed baseline holds typed Y words; an observed record holds LE bytes. */
static uint32_t base_gamma_y(const uint32_t *words, const uint8_t *rec, unsigned i) {
    return words ? words[i] : look_gamma_word(rec + 4u*i);
}

static void mix_gamma_grids(const uint8_t *src, const uint32_t *ys, const uint8_t *base_rec,
                            const uint8_t *base_div,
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
            wr_u32(dst + 4*i, mix_gamma_knot(base_gamma_y(ys, base_rec, bi+j),
                                              base_gamma_y(ys, base_rec, bi+j+1u), rel-j*bs, span,
                                              look_gamma_word(src+4*i), strength));
        }
        start += width;
        bi += 1u << base_div[seg];
    }
}

static void blend_gamma_y(const uint8_t *src, const uint32_t *base_y, const uint8_t *base_rec,
                          const uint8_t *base_div, uint32_t strength, uint8_t *dst) {
    if (cache_equal(base_div, src + 516, 12u)) {
        for (unsigned i = 0; i < 129; ++i) {
            uint32_t y = (base_gamma_y(base_y, base_rec, i) * (100u-strength) +
                          look_gamma_word(src+4*i) * strength + 50u) / 100u;
            wr_u32(dst + 4*i, y);
        }
    } else {
        mix_gamma_grids(src, base_y, base_rec, base_div, strength, dst);
    }
    cache_copy(dst + 0x220, dst + 512, 4);
}

static int mix_direct_record(uint8_t out[A9CLUT_CP_GAMMA_REC_BYTES],
                                 const uint8_t factory[A9CLUT_CP_GAMMA_REC_BYTES],
                                 const uint8_t authored[A9CLUT_CP_GAMMA_REC_BYTES],
                                 uint16_t strength, unsigned column, int live) {
    if (!out || !authored || !p6_strength_valid(strength) ||
        look_gamma_word(authored + 0x23c) != A9CLUT_CP_GAMMA_TAIL_VALUE ||
        !look_gamma_valid(authored, column, live)) return 0;
    if (strength != 100u) {
        if (!factory || !look_gamma_grid_valid(factory + 516) ||
            look_gamma_word(factory + 0x23c) != A9CLUT_CP_GAMMA_TAIL_VALUE ||
            look_gamma_word(factory + 0x224) != look_gamma_word(authored + 0x224)) return 0;
        uint32_t prev = 0;
        for (unsigned i = 0; i < 129; ++i) {
            uint32_t y = look_gamma_word(factory + 4*i);
            if (y < prev || y > 0x3ffffu || (!i && y)) return 0;
            prev = y;
        }
        if (!prev || prev != look_gamma_word(factory + 0x220)) return 0;
    }
    cache_copy(out, authored, A9CLUT_CP_GAMMA_REC_BYTES);
    if (strength != 100u) blend_gamma_y(authored, NULL, factory, factory + 516, strength, out);
    return 1;
}

int a9clut_mix_live_gamma_record(uint8_t *out, const uint8_t *factory,
                                 const uint8_t *authored, uint16_t strength) {
    return mix_direct_record(out,factory,authored,strength,6,1);
}

int a9clut_mix_photo_gamma_record(uint8_t *out, const uint8_t *factory,
                                  const uint8_t *authored, uint16_t strength, unsigned column) {
    return mix_direct_record(out,factory,authored,strength,column,0);
}

static void materialize_gamma_rec(const uint8_t src572[572],
                                  const uint32_t base_y[129],
                                  const uint8_t base_div[12],
                                  uint32_t strength,
                                  uint8_t dst576[576]) {
    cache_copy(dst576, src572, 572u);
    if (strength < 100u && base_y != NULL)
        blend_gamma_y(src572, base_y, NULL, base_div, strength, dst576);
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
    const int16_t *pc = strength < 100u ? base->photo_cc1 : NULL;
    const int16_t *lc = strength < 100u ? base->live_cc1 : NULL;
    const int16_t *pm = strength < 100u ? base->photo_blk13 : NULL;
    const int16_t *lm = strength < 100u ? base->live_blk13 : NULL;
    rc = cc1_inputs(photo + A9CLUT_BR_CC1_OFF, pc);
    if (rc != A9CLUT_ST_OK) return rc;
    rc = cc1_inputs(live + A9CLUT_BR_CC1_OFF, lc);
    if (rc != A9CLUT_ST_OK) return rc;
    rc = matrix_inputs(photo+A9CLUT_BR_BLK13_OFF, pm);
    if (rc != A9CLUT_ST_OK) return rc;
    rc = matrix_inputs(live+A9CLUT_BR_BLK13_OFF, lm);
    if (rc != A9CLUT_ST_OK) return rc;
    if (has_grid) {
        /* Cache and transport store bytes; the RGB hardware fields only
         * carry seven signed bits. Validate both branches before any write. */
        const int8_t *grid = (const int8_t *)(env + A9CLUT_P3_GRID_OFF);
        for (unsigned i = 0; i < A9CLUT_P3_GRID_BYTES; ++i)
            if (grid[i] < -64 || grid[i] > 63) return A9CLUT_ST_FORMAT;
    }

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
            /* The A7 derived record synchronizes +0x220 with its last Y
             * and preserves the author's +0x224. Do not silently replace
             * a stock contrast/effect input bound with a different value. */
            if (base->gamma_input_bounds[c][0] != y[128] ||
                base->gamma_input_bounds[c][1] != look_gamma_word(src + 0x224))
                return A9CLUT_ST_NOT_READY;
        }
    }

    /* 1. CC1 coefficients (24 int16 per branch) */
    materialize_cc1(photo + A9CLUT_BR_CC1_OFF, pc, strength, out->photo_cc1);
    materialize_cc1(live + A9CLUT_BR_CC1_OFF, lc, strength, out->live_cc1);

    /* 2. Block13 matrices (288 int16 per branch) */
    materialize_matrix(photo+A9CLUT_BR_BLK13_OFF, pm, strength, out->photo_blk13, out->matrix_domain[0]);
    materialize_matrix(live+A9CLUT_BR_BLK13_OFF, lm, strength, out->live_blk13, out->matrix_domain[1]);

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
    out->deferred_strength = 0u;
    return A9CLUT_ST_OK;
}
