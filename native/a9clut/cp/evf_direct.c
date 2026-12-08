#include "evf_direct.h"
#include "cache_common.h"
#include "look_gamma.h"

enum {
    WRAPPER = 4, X = 0x28, DIV = 0x22c, Y = 0x25c,
    SAMPLES = 129, Y_BYTES = SAMPLES * 4
};

/* Exactly one of check and out is supplied. The same field map is used
 * for read-only verification and for the write pass. */
static int field(const uint8_t *check, uint8_t *out, unsigned off,
                 const uint8_t *source, unsigned bytes) {
    if (check) return cache_equal(check + off, source, bytes);
    cache_copy(out + off, source, bytes);
    return 1;
}

static int word_field(const uint8_t *check, uint8_t *out, unsigned off, uint32_t word) {
    if (check) return look_gamma_word(check + off) == word;
    for (unsigned i = 0; i < 4; ++i) {
        out[off + i] = (uint8_t)word;
        word >>= 8;
    }
    return 1;
}

/* The native direct loop copies words without clamping. Limit candidates to
 * the admitted live Y shape, independently of the record's companion bytes. */
static int live_y_valid(const uint8_t *rec) {
    uint32_t prev = 0;
    for (unsigned i = 0; i < SAMPLES; ++i) {
        uint32_t y = look_gamma_word(rec + 4u*i);
        if (y < prev || y > 0x3ffffu || (!i && y)) return 0;
        prev = y;
    }
    return prev && prev == look_gamma_word(rec + 0x220);
}

/* Called only with validated divisions. Preserve caller-owned wrapper,
 * slot pointers, row selection, padding and cfg-derived bytes. */
static int project(const a9evf_direct_pair *check, a9evf_direct_pair *out,
                   const uint8_t *rec, uint32_t bytes) {
    const uint8_t *cw = check ? check->block + WRAPPER : NULL;
    uint8_t *w = out ? out->block + WRAPPER : NULL;
    unsigned index = 0, x = 0;
    if (!word_field(cw, w, X, 0)) return 0;
    for (unsigned seg = 0; seg < 12; ++seg) {
        unsigned e = rec[Y_BYTES + seg];
        unsigned n = 1u << e, step = look_gamma_widths[seg] >> e;
        if (!word_field(cw, w, DIV + 4u*seg, e)) return 0;
        for (unsigned k = 0; k < n; ++k) {
            x += step;
            if (!word_field(cw, w, X + 4u*(++index), x < 65535u ? x : 65535u))
                return 0;
        }
    }

    /* 0x483332..0x483356: full work fields; 0x48397C..0x48398C:
     * their low halfwords in the compact work header. */
    if (!field(cw, w, Y, rec, Y_BYTES) ||
        !field(cw, w, 0x460, rec + 0x210, 8) ||
        !field(cw, w, 0x468, rec + 0x218, 2) ||
        !field(cw, w, 0x46c, rec + 0x220, 8) ||
        !field(cw, w, 0x02, rec + 0x210, 2) ||
        !field(cw, w, 0x04, rec + 0x214, 2) ||
        !field(cw, w, 0x06, rec + 0x218, 2))
        return 0;

    /* The companion reread at 0x4839B6 feeds these fields, not the Y loop. */
    const uint8_t *cm = check ? check->meta : NULL;
    uint8_t *m = out ? out->meta : NULL;
    return field(cm, m, 0x10, rec + 0x228, 16) &&
           field(cm, m, 0x20, rec + 0x238, 1) &&
           word_field(cm, m, 0x24, bytes == A9EVF_DIRECT_RECORD_BYTES
                      ? look_gamma_word(rec + 0x23c) : 0);
}

/* Only called after all checks. Preserve the original copy semantics even
 * if the two pairs overlap, and skip the copy for the in-place case. */
static void write_candidate(a9evf_direct_pair *out, const a9evf_direct_pair *factory,
                            const uint8_t *live, uint32_t bytes) {
    if (out != factory) {
        uintptr_t delta = (uintptr_t)out - (uintptr_t)factory;
        if (delta < sizeof(*out)) {
            uint8_t *dst = (uint8_t *)out;
            const uint8_t *src = (const uint8_t *)factory;
            for (unsigned i = sizeof(*out); i; --i) dst[i - 1] = src[i - 1];
        } else {
            cache_copy(out, factory, sizeof(*out));
        }
    }
    (void)project(NULL, out, live, bytes);
}

/* An aliased live record would otherwise be overwritten during projection.
 * Keep its snapshot off the normal path, including ordinary out == factory. */
__attribute__((noinline))
static void write_aliased_live(a9evf_direct_pair *out, const a9evf_direct_pair *factory,
                               const uint8_t *live, uint32_t bytes) {
    uint8_t saved[A9EVF_DIRECT_RECORD_BYTES];
    cache_copy(saved, live, bytes);
    write_candidate(out, factory, saved, bytes);
}

int a9evf_direct_candidate(a9evf_direct_pair *out, const a9evf_direct_pair *factory,
                           const uint8_t original[A9EVF_DIRECT_RECORD_BYTES],
                           const uint8_t *live, uint32_t live_bytes,
                           uint32_t work_va, uint32_t evidence) {
    if (!out || !factory || !original || !live || evidence != A9EVF_DIRECT_REQUIRED ||
        (live_bytes != A9EVF_DIRECT_LIVE_BYTES && live_bytes != A9EVF_DIRECT_RECORD_BYTES) ||
        !work_va || (work_va & 3u) || work_va > UINT32_MAX - A9EVF_DIRECT_BLOCK_BYTES)
        return 0;

    const uint8_t *w = factory->block + WRAPPER;
    if (look_gamma_word(w + 8) != work_va + Y || look_gamma_word(w + 12) != work_va + DIV ||
        w[0x19] || factory->meta[0x0c] ||
        !look_gamma_grid_valid(original + Y_BYTES) ||
        !look_gamma_grid_valid(live + Y_BYTES) || !live_y_valid(live) ||
        !project(factory, NULL, original, A9EVF_DIRECT_RECORD_BYTES))
        return 0;

    uintptr_t dst = (uintptr_t)out, src = (uintptr_t)live;
    if (src >= dst ? src - dst < sizeof(*out) : dst - src < live_bytes)
        write_aliased_live(out, factory, live, live_bytes);
    else
        write_candidate(out, factory, live, live_bytes);
    return 1;
}
