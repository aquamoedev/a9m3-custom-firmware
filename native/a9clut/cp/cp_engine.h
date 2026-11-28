#ifndef A9CLUT_CP_ENGINE_H
#define A9CLUT_CP_ENGINE_H

#include <stdint.h>
#include "a9clut_abi.h"
#include "a9clut_proto.h"
#include "cache_core.h"
#include "p6_blend.h"

/* Maximum concurrent pinned capture-task snapshot contexts */
#define A9CLUT_CAP_SLOTS 64u

typedef struct {
    void     *owner;
    p6c_lease lease;
} a9clut_cap_slot;

/* Relocated 178 x 7 Gamma pointer table in CLUT_RW (52 stock + 63*2 custom).
 * Stock 0x482F52/483876/4838C4/4839AA/B70CCE movw/movt are patched to point here. */
extern uint32_t a9clut_gamma_table[A9CLUT_CP_GAMMA_TOTAL_ROWS][A9CLUT_CP_GAMMA_COLS];

/* Global CP engine state (lives in CLUT_RW) */
typedef struct {
    uint32_t           initialized;
    uint32_t           active_marker; /* 0 = off/stock, 0xC0..0xFE = active bank */
    p6c_lease          active_lease;
    p6c_cache          cache;
    a9clut_bank_payload *bank_pool[P6C_BANKS];

    /* Serialized upload staging state */
    uint32_t           upload_active;
    uint32_t           upload_total;
    uint32_t           upload_received;
    p6c_lease          upload_lease;
    uint8_t            stage_buf[A9CLUT_P3_FULL_BYTES];

    /* Capture task snapshot leases (for GFW freeze / retire safety) */
    uint32_t           cap_lock;
    a9clut_cap_slot    cap_slots[A9CLUT_CAP_SLOTS];
} a9clut_cp_state;

extern a9clut_cp_state g_a9clut_cp;
/* Read-only link input. NULL until both ILCE-9M3 default branches are known. */
extern const a9clut_st_baseline *const a9clut_cp_fixed_st;

/* External stock CP hooks (provided by cp_gates.S or Unicorn harness stubs) */
extern void *a9clut_cp_malloc(uint32_t size);
extern void  a9clut_cp_free(void *ptr);
extern void  a9clut_cp_send_reply(const void *buf, uint32_t len, uint32_t dst_id);
extern void  a9clut_cp_cc1_delta_helper(int16_t out8[8], void *ctx);

/* Boot & lifecycle */
void    a9clut_cp_boot_init(void);
void    a9clut_cp_cap_pin(void *owner, uint32_t style_marker);
void    a9clut_cp_cap_unpin(void *owner);

/* RPC handler (called from 0x38E2AC hook when api_id == 0x41F0) */
int32_t a9clut_cp_rpc_dispatch(const void *msg, uint32_t msg_src);

/* Color consumer gates (return 1 if handled custom, 0 to fall through to stock) */
int32_t a9clut_cp_cc1_gate(int16_t out24[24], uint32_t color_id, void *ctx, uint32_t is_live);
int32_t a9clut_cp_blk13_gate(int16_t *out, uint32_t mode, void *ctx, uint32_t color_id);
int32_t a9clut_cp_gamma_gate(const void *cfg, uint32_t is_live, uint32_t flag,
                             uint32_t *out_row1, uint32_t *out_row2);
/* Called only for a custom marker with a non-null descriptor. */
void a9clut_cp_set_custom_grid(void *fp, uint8_t *desc, uint32_t color_id);
uint32_t a9clut_cp_makernote_map(uint32_t style_marker);

#endif /* A9CLUT_CP_ENGINE_H */
