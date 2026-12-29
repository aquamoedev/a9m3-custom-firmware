#include "cp_engine.h"
#include "cache_common.h"
#include <stddef.h>

/* ============================================================================
 * Sony A9M3 (4.00) CP Color Engine & Consumer Gates (ARMv7-A Thumb-2)
 * Zero libc dependencies. Published table storage is retained until CP reset.
 * Capture tasks need no additional lock or per-owner lease for this policy.
 * ============================================================================ */

/* Relocated 178 x 7 Gamma pointer table in CLUT_RW (52 stock + 63*2 custom) */
uint32_t a9clut_gamma_table[A9CLUT_CP_GAMMA_TOTAL_ROWS][A9CLUT_CP_GAMMA_COLS];

/* Global CP engine state in CLUT_RW */
a9clut_cp_state g_a9clut_cp;

static void cp_zero(void *dst, uint32_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) *p++ = 0;
}

/* Boot initialization (called once from ARM boot_mmu_wrapper after mapping CLUT_RW/RX) */
void a9clut_cp_boot_init(void) {
    extern void a9clut_unified_reset(void);
    a9clut_unified_reset();
#ifdef A9PHOTO_INLINE_RESEARCH
    a9photo_dir_retire();
#ifdef A9CLUT_PHOTO_TASKS
    extern void a9photo_book_boot(void);
    a9photo_book_boot();
#endif
#endif
    cp_zero(&g_a9clut_cp, (uint32_t)sizeof(g_a9clut_cp));
    cp_zero(a9clut_gamma_table, (uint32_t)sizeof(a9clut_gamma_table));
    a9m3_cp_uipc_v4_boot_init();
#ifdef A9OG_MOVIE_FRAMEWORK
    a9og_cp_boot_init();
#endif
    p6c_init(&g_a9clut_cp.cache);

    /* 1. Copy stock 52 x 7 Gamma pointer table from 0x013B94A8 -> a9clut_gamma_table[0..51] */
    const uint32_t *stock_tbl = (const uint32_t *)(uintptr_t)A9CLUT_CP_GAMMA_STOCK_TBL;
    for (uint32_t r = 0; r < A9CLUT_CP_GAMMA_STOCK_ROWS; r++) {
        for (uint32_t c = 0; c < A9CLUT_CP_GAMMA_COLS; c++) {
            a9clut_gamma_table[r][c] = stock_tbl[r * A9CLUT_CP_GAMMA_COLS + c];
        }
    }

    __asm__ volatile("dmb sy" ::: "memory");
    g_a9clut_cp.initialized = 1u;
}

__attribute__((retain)) const a9clut_bank_payload *a9clut_cp_bank_endpoint(uint32_t bank) {
    if (!p6c_refs(&g_a9clut_cp.cache, bank)) return NULL;
    return g_a9clut_cp.endpoint_pool[bank];
}

/* Three endpoints for the 48-byte main output. Never call for the 32-byte aux output. */
void a9clut_cp_expand_cc1(int16_t out24[24], const int16_t src[24], void *ctx) {
    int16_t dyn_delta[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    if (ctx) {
        a9clut_cp_cc1_delta_helper(dyn_delta, ctx);
    }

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
}

int32_t a9clut_cp_cc1_gate(int16_t out24[24], uint32_t color_id, void *ctx, uint32_t is_live) {
    if (!g_a9clut_cp.initialized || !a9clut_is_custom_marker(color_id) || !out24)
        return 0;
    uint32_t bank_idx = a9clut_marker_to_bank(color_id);
    p6c_lease lease = { 0, 0, 0 };
    if (p6c_acquire_current(&g_a9clut_cp.cache, bank_idx, &lease) != P6C_OK)
        return 0;
    const a9clut_bank_payload *bp = g_a9clut_cp.bank_pool[bank_idx];
    int usable = bp && !bp->deferred_strength;
    if (usable) a9clut_cp_expand_cc1(out24, is_live ? bp->live_cc1 : bp->photo_cc1, ctx);
    (void)p6c_release(&g_a9clut_cp.cache, &lease);
    return usable;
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
    if (!bp || bp->deferred_strength) {
        (void)p6c_release(&g_a9clut_cp.cache, &lease);
        return 0;
    }

    if (group > 15u) group = 0u;
    const uint8_t *inner = *(const uint8_t *const *)((const uint8_t *)ctx + 4u);
    if (!inner) {
        (void)p6c_release(&g_a9clut_cp.cache, &lease);
        return 0;
    }
    /* Legacy private-marker caller; the task-bound photo path supplies the
     * branch explicitly and does not infer it from this header. */
    const uint8_t *hdr = *(const uint8_t *const *)ctx;
    uint32_t is_live = (hdr && hdr[1] == 0u) ? 1u : 0u;
    int ok = a9clut_expand_matrix(bp, is_live, group, (const uint16_t *)(inner+0x1a0u), out);
    (void)p6c_release(&g_a9clut_cp.cache, &lease);
    return ok;
}

/* ---------- Consumer Gate 4: 405-Grid Producer (0x245B78) ---------- */
void a9clut_cp_set_custom_grid(void *fp, uint8_t *desc, uint32_t color_id) {
    /* The entry wrapper handles stock styles separately. It passes the actual
     * descriptor, which is reused when a later look has no grid. */
    uint32_t bank_idx = a9clut_marker_to_bank(color_id);
    p6c_lease lease = { 0, 0, 0 };
    const int8_t *grid = NULL;
    if (g_a9clut_cp.initialized &&
        p6c_acquire_current(&g_a9clut_cp.cache, bank_idx, &lease) == P6C_OK) {
        const a9clut_bank_payload *bp = g_a9clut_cp.bank_pool[bank_idx];
        if (bp && !bp->deferred_strength && bp->has_grid) {
            const uint8_t *hdr = fp ? *(const uint8_t *const *)fp : NULL;
            grid = hdr && hdr[1] == 0 ? bp->live_grid : bp->photo_grid;
        }
    }
    *(const int8_t **)(desc + 0x184u) = grid;
    desc[0x188u] = desc[0x189u] = (grid != NULL);
    if (lease.held) (void)p6c_release(&g_a9clut_cp.cache, &lease);
}
