#ifndef A9OG_CP_ENGINE_H
#define A9OG_CP_ENGINE_H

#include <stdint.h>
#include <stddef.h>
#include "og_proto.h"

/* ============================================================================
 * Sony ILCE-9M3 (4.00) CP 3-State Open Gate Engine (ARMv7-A Thumb-2)
 *
 * Strategy 1 (Zero Seg 2 RO mutation, zero DACR switch, zero NVRAM touch):
 *   - Immutable Start-Set records & descriptors live in .rodata (CLUT_RX).
 *   - Volatile control block (g_a9og_cp) is strictly 64 bytes in CLUT_RW,
 *     preserving >200 B headroom and PILOT_ST [0x111FC0, 0x112000).
 *   - Hook 1 @ 0x00323800 (4-byte BL): redirects 0x8ea250() result BEFORE
 *     0x323804 copies +0x34..+0x40 into Movie object 0x13a6694.
 *   - Hook 2 @ 0x005131EE (6-byte BL+NOP): gates 4-scaler split strictly
 *     on effective_mode == A9OG_MODE_57K32, preserving exact stock flags.
 * ============================================================================ */

/* Stock CP Start-Set descriptor entry (12 bytes: buf, byte_len, count) */
typedef struct {
    uint32_t buf_va;
    uint32_t byte_len;
    uint32_t record_count;
} a9og_ss_desc_t;

_Static_assert(sizeof(a9og_ss_desc_t) == 12u, "CP Start-Set descriptor is 12 bytes");

/* Stock CP Start-Set 4-pointer bundle returned by 0x8ea250 (16 bytes) */
typedef struct {
    uint32_t stop_desc;
    uint32_t release_desc;
    uint32_t pre_desc;
    uint32_t post_desc;
} a9og_ss_bundle_t;

_Static_assert(sizeof(a9og_ss_bundle_t) == 16u, "CP Start-Set bundle is 16 bytes");

/* Volatile CP Open Gate control block (strictly <= 64 B in CLUT_RW!) */
typedef struct {
    uint32_t initialized;
    uint32_t generation;
    uint32_t session_id;
    uint32_t redirect_hits;
    uint32_t split4_hits;
    uint16_t boot_epoch;
    uint16_t active_flags;
    uint16_t staged_flags;
    uint16_t last_drive_mode;
    uint16_t last_mode_code;
    uint16_t target_width;
    uint16_t target_height;
    uint8_t  cp_state;
    uint8_t  staged_mode;
    uint8_t  committed_mode;
    uint8_t  effective_mode;
    uint8_t  staged_ss_profile;
    uint8_t  committed_ss_profile;
    uint8_t  reserved[22];
} a9og_cp_state;

_Static_assert(sizeof(a9og_cp_state) == 64u, "a9og_cp_state must stay 64 bytes in CLUT_RW");

extern a9og_cp_state g_a9og_cp;

/* Immutable CLUT_RX Start-Set bundles (og_tables.c) */
extern const a9og_ss_bundle_t a9og_ss_6f_114_bundle;
extern const a9og_ss_bundle_t a9og_ss_70_reserved_bundle;
extern const uint8_t          a9og_ss_70_ready;

/* Lifecycle & RPC entrypoints */
void    a9og_cp_boot_init(void);
int32_t a9og_cp_rpc_handle(const void *msg, int32_t msg_size, uint32_t msg_src);

/* Hook backends invoked from og_gates.S */
const void *a9og_cp_select_startset(uint32_t mode_code,
                                    const uint32_t *movie_obj,
                                    const void *stock_bundle);
uint32_t    a9og_cp_want_4_scalers(void);

#endif /* A9OG_CP_ENGINE_H */
