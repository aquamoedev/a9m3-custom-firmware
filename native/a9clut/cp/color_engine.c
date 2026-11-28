#include "cp_engine.h"
#include "cache_common.h"
#include <stddef.h>

/* ============================================================================
 * Sony A9M3 (4.00) CP Color Engine & Consumer Gates (ARMv7-A Thumb-2)
 * Zero libc dependencies. Uses cache_core.c atomic refcount leases for every
 * active, preview, and capture-task consumer.
 * ============================================================================ */

/* Relocated 178 x 7 Gamma pointer table in CLUT_RW (52 stock + 63*2 custom) */
uint32_t a9clut_gamma_table[A9CLUT_CP_GAMMA_TOTAL_ROWS][A9CLUT_CP_GAMMA_COLS];

/* Global CP engine state in CLUT_RW */
a9clut_cp_state g_a9clut_cp;

static void cp_zero(void *dst, uint32_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) *p++ = 0;
}

static inline void cap_lock_enter(void) {
    uint32_t exp;
    do {
        exp = 0u;
    } while (!__atomic_compare_exchange_n(&g_a9clut_cp.cap_lock, &exp, 1u, 0,
                                          __ATOMIC_ACQUIRE, __ATOMIC_RELAXED));
}

static inline void cap_lock_leave(void) {
    __atomic_store_n(&g_a9clut_cp.cap_lock, 0u, __ATOMIC_RELEASE);
}

/* Boot initialization (called once from ARM boot_mmu_wrapper after mapping CLUT_RW/RX) */
void a9clut_cp_boot_init(void) {
    cp_zero(&g_a9clut_cp, (uint32_t)sizeof(g_a9clut_cp));
    cp_zero(a9clut_gamma_table, (uint32_t)sizeof(a9clut_gamma_table));
    p6c_init(&g_a9clut_cp.cache);

    /* 1. Copy stock 52 x 7 Gamma pointer table from 0x013B94A8 -> a9clut_gamma_table[0..51] */
    const uint32_t *stock_tbl = (const uint32_t *)(uintptr_t)A9CLUT_CP_GAMMA_STOCK_TBL;
    for (uint32_t r = 0; r < A9CLUT_CP_GAMMA_STOCK_ROWS; r++) {
        for (uint32_t c = 0; c < A9CLUT_CP_GAMMA_COLS; c++) {
            a9clut_gamma_table[r][c] = stock_tbl[r * A9CLUT_CP_GAMMA_COLS + c];
        }
    }

    /* 2. Capture fixed ST Gamma baselines from stock ROM:
     *    - Row 0 (ctx 0..6): ST Photo Gamma
     *    - Row 10 (ctx 6):   ST Live Gamma */
    for (uint32_t c = 0; c < A9CLUT_CP_GAMMA_COLS; c++) {
        uint32_t ptr = a9clut_gamma_table[0][c];
        if (ptr) {
            const uint32_t *y = (const uint32_t *)(uintptr_t)ptr;
            for (uint32_t i = 0; i < 129u; i++) {
                g_a9clut_cp.st_base.photo_gamma_y[c][i] = y[i];
            }
        }
    }
    uint32_t live_ptr = a9clut_gamma_table[10][6];
    if (live_ptr) {
        const uint32_t *y = (const uint32_t *)(uintptr_t)live_ptr;
        for (uint32_t i = 0; i < 129u; i++) {
            g_a9clut_cp.st_base.live_gamma_y[i] = y[i];
        }
    }

    __asm__ volatile("dmb sy" ::: "memory");
    g_a9clut_cp.initialized = 1u;
}

/* ---------- Capture Task Snapshot Lease Tracking (GFW Freeze / Retire) ---------- */
void a9clut_cp_cap_pin(void *owner, uint32_t style_marker) {
    if (!owner || !g_a9clut_cp.initialized) return;

    cap_lock_enter();
    /* Release any previous lease attached to the same recycled snapshot slot */
    int free_idx = -1;
    for (uint32_t i = 0; i < A9CLUT_CAP_SLOTS; i++) {
        if (g_a9clut_cp.cap_slots[i].owner == owner) {
            if (g_a9clut_cp.cap_slots[i].lease.held) {
                (void)p6c_release(&g_a9clut_cp.cache, &g_a9clut_cp.cap_slots[i].lease);
            }
            g_a9clut_cp.cap_slots[i].owner = NULL;
            if (free_idx < 0) free_idx = (int)i;
        } else if (g_a9clut_cp.cap_slots[i].owner == NULL && free_idx < 0) {
            free_idx = (int)i;
        }
    }

    if (a9clut_is_custom_marker(style_marker) && free_idx >= 0) {
        uint32_t bank = a9clut_marker_to_bank(style_marker);
        p6c_lease l = { 0, 0, 0 };
        if (p6c_acquire_current(&g_a9clut_cp.cache, bank, &l) == P6C_OK) {
            g_a9clut_cp.cap_slots[free_idx].owner = owner;
            g_a9clut_cp.cap_slots[free_idx].lease = l;
        }
    }
    cap_lock_leave();
}

void a9clut_cp_cap_unpin(void *owner) {
    if (!owner || !g_a9clut_cp.initialized) return;
    cap_lock_enter();
    for (uint32_t i = 0; i < A9CLUT_CAP_SLOTS; i++) {
        if (g_a9clut_cp.cap_slots[i].owner == owner) {
            if (g_a9clut_cp.cap_slots[i].lease.held) {
                (void)p6c_release(&g_a9clut_cp.cache, &g_a9clut_cp.cap_slots[i].lease);
            }
            g_a9clut_cp.cap_slots[i].owner = NULL;
            break;
        }
    }
    cap_lock_leave();
}

/* ---------- Consumer Gate 1: CC1 Coefficients (0x7AB8B4 Photo & 0x7ABC0C Live) ---------- */
int32_t a9clut_cp_cc1_gate(int16_t out24[24], uint32_t color_id, void *ctx, uint32_t is_live) {
    if (!g_a9clut_cp.initialized || !a9clut_is_custom_marker(color_id) || !out24)
        return 0;

    uint32_t bank_idx = a9clut_marker_to_bank(color_id);
    p6c_lease lease = { 0, 0, 0 };
    if (p6c_acquire_current(&g_a9clut_cp.cache, bank_idx, &lease) != P6C_OK)
        return 0; /* Fall back cleanly to stock ST */

    const a9clut_bank_payload *bp = g_a9clut_cp.bank_pool[bank_idx];
    if (!bp) {
        (void)p6c_release(&g_a9clut_cp.cache, &lease);
        return 0;
    }

    int16_t dyn_delta[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    if (ctx) {
        a9clut_cp_cc1_delta_helper(dyn_delta, ctx);
    }

    const int16_t *src = is_live ? bp->live_cc1 : bp->photo_cc1;
    /* Exact stock formula verified at 0x7AB966..0x7AB988:
     *   out[0..7]   = B[i] + dyn_delta[i]
     *   out[8..15]  = out[i] + dA1[i]
     *   out[16..23] = out[i] + dA2[i] */
    for (uint32_t i = 0; i < 8u; i++) {
        int16_t b = (int16_t)(src[i] + dyn_delta[i]);
        out24[i]       = b;
        out24[8u + i]  = (int16_t)(b + src[8u + i]);
        out24[16u + i] = (int16_t)(b + src[16u + i]);
    }

    (void)p6c_release(&g_a9clut_cp.cache, &lease);
    return 1;
}

/* ---------- Consumer Gate 2: Block13 3x16x6 Matrix Expansion (0x7AB662) ---------- */
/* Stock signature verified @ 0x7AB662:
 *   r0 = int16_t out[27] (3 endpoints x 9 matrix elements)
 *   r1 = uint32_t group (0..15)
 *   r2 = void *ctx (where *(ctx+4) has u16 diag[3] at +0x1A0, +0x1A2, +0x1A4)
 *   r3 = uint32_t color_id (0xC0..0xFE for custom banks) */
int32_t a9clut_cp_blk13_gate(int16_t *out, uint32_t group, void *ctx, uint32_t color_id) {
    if (!g_a9clut_cp.initialized || !a9clut_is_custom_marker(color_id) || !out || !ctx)
        return 0;

    uint32_t bank_idx = a9clut_marker_to_bank(color_id);
    p6c_lease lease = { 0, 0, 0 };
    if (p6c_acquire_current(&g_a9clut_cp.cache, bank_idx, &lease) != P6C_OK)
        return 0;

    const a9clut_bank_payload *bp = g_a9clut_cp.bank_pool[bank_idx];
    if (!bp) {
        (void)p6c_release(&g_a9clut_cp.cache, &lease);
        return 0;
    }

    if (group > 15u) group = 0u;
    const uint8_t *inner = *(const uint8_t *const *)((const uint8_t *)ctx + 4u);
    if (!inner) {
        (void)p6c_release(&g_a9clut_cp.cache, &lease);
        return 0;
    }
    uint16_t da = *(const uint16_t *)(inner + 0x1A0u);
    uint16_t db = *(const uint16_t *)(inner + 0x1A2u);
    uint16_t dc = *(const uint16_t *)(inner + 0x1A4u);

    /* Detect live vs photo branch via *(ctx)->is_photo byte if available, else photo */
    const uint8_t *hdr = *(const uint8_t *const *)ctx;
    uint32_t is_live = (hdr && hdr[1] == 0u) ? 1u : 0u;
    const int16_t *fam = is_live ? bp->live_blk13 : bp->photo_blk13;

    /* Exact expansion verified @ 0x7AB722..0x7AB77E:
     *   [a+p+q, -p, -q, -r, b+r+s, -s, -t, -u, c+t+u] for endpoints e=0..2 */
    for (uint32_t e = 0; e < 3u; e++) {
        const int16_t *t = fam + (e * 16u + group) * 6u;
        int16_t p = t[0], q = t[1], r = t[2], s = t[3], tv = t[4], u = t[5];
        int16_t *dst = out + e * 9u;
        dst[0] = (int16_t)((int32_t)da + p + q);
        dst[1] = (int16_t)(-p);
        dst[2] = (int16_t)(-q);
        dst[3] = (int16_t)(-r);
        dst[4] = (int16_t)((int32_t)db + r + s);
        dst[5] = (int16_t)(-s);
        dst[6] = (int16_t)(-tv);
        dst[7] = (int16_t)(-u);
        dst[8] = (int16_t)((int32_t)dc + tv + u);
    }

    (void)p6c_release(&g_a9clut_cp.cache, &lease);
    return 1;
}

/* ---------- Consumer Gate 3: Gamma Row Selector (0x482C20) ---------- */
int32_t a9clut_cp_gamma_gate(const void *cfg, uint32_t is_live, uint32_t flag,
                             uint32_t *out_row1, uint32_t *out_row2) {
    (void)flag;
    if (!g_a9clut_cp.initialized || !cfg || !out_row1 || !out_row2)
        return 0;

    /* Stock 0x482C58 checks cfg[+0xC] (if != 0xFF uses PP/CL table, else cfg[+0x0]) */
    const uint32_t *w = (const uint32_t *)cfg;
    uint32_t style = (w[3] != 0xFFu) ? w[3] : w[0];
    if (!a9clut_is_custom_marker(style))
        return 0;

    uint32_t bank_idx = a9clut_marker_to_bank(style);
    p6c_lease lease = { 0, 0, 0 };
    if (p6c_acquire_current(&g_a9clut_cp.cache, bank_idx, &lease) != P6C_OK)
        return 0;

    uint32_t row = A9CLUT_CP_GAMMA_STOCK_ROWS + bank_idx * 2u + (is_live ? 1u : 0u);
    *out_row1 = row;
    *out_row2 = row;
    (void)p6c_release(&g_a9clut_cp.cache, &lease);
    return 1;
}

/* ---------- Consumer Gate 4: 405-Grid Producer (0x245B78) ---------- */
int32_t a9clut_cp_grid_gate(void *fp, void *r8, uint32_t color_id,
                            const int8_t **out_ptr, uint32_t *out_enable) {
    if (!g_a9clut_cp.initialized || !a9clut_is_custom_marker(color_id) || !out_ptr || !out_enable)
        return 0;

    uint32_t bank_idx = a9clut_marker_to_bank(color_id);
    p6c_lease lease = { 0, 0, 0 };
    if (p6c_acquire_current(&g_a9clut_cp.cache, bank_idx, &lease) != P6C_OK) {
        *out_ptr = NULL;
        *out_enable = 0u;
        return 1;
    }

    const a9clut_bank_payload *bp = g_a9clut_cp.bank_pool[bank_idx];
    if (!bp || !bp->has_grid) {
        *out_ptr = NULL;
        *out_enable = 0u;
        (void)p6c_release(&g_a9clut_cp.cache, &lease);
        return 1;
    }

    /* Determine live vs photo from [[fp] + 1] (0 = live, 1 = photo; verified @ 0x245B8A) */
    uint32_t is_photo = 1u;
    if (fp) {
        const uint8_t *sl = *(const uint8_t *const *)fp;
        if (sl) is_photo = sl[1];
    }
    const int8_t *gptr = is_photo ? bp->photo_grid : bp->live_grid;
    *out_ptr = gptr;
    *out_enable = 1u;

    /* Populate stock grid descriptor fields at r5 = [r8 + 8]: +0x184 ptr, +0x188=1, +0x189=1 */
    if (r8) {
        uint8_t *r5 = *(uint8_t **)((uint8_t *)r8 + 8u);
        if (r5) {
            *(const int8_t **)(r5 + 0x184u) = gptr;
            r5[0x188u] = 1u;
            r5[0x189u] = 1u;
        }
    }

    (void)p6c_release(&g_a9clut_cp.cache, &lease);
    return 1;
}

/* ---------- Consumer Gate 5: MakerNote Safe Fallback (0x259B5C) ---------- */
uint32_t a9clut_cp_makernote_map(uint32_t style_marker) {
    /* Map private custom markers 0xC0..0xFE safely to stock FL2 (0x13) for EXIF tags */
    if (a9clut_is_custom_marker(style_marker)) return 0x13u;
    return style_marker;
}
