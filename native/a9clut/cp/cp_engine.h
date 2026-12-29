#ifndef A9CLUT_CP_ENGINE_H
#define A9CLUT_CP_ENGINE_H

#include <stdint.h>
#include "a9clut_abi.h"
#include "a9clut_proto.h"
#include "cache_core.h"
#include "p6_blend.h"
#include "evf_gamma.h"

/* Relocated 178 x 7 Gamma pointer table in CLUT_RW (52 stock + 63*2 custom).
 * Stock 0x482F52/483876/4838C4/4839AA/B70CCE movw/movt are patched to point here. */
extern uint32_t a9clut_gamma_table[A9CLUT_CP_GAMMA_TOTAL_ROWS][A9CLUT_CP_GAMMA_COLS];

/* Global CP engine state (lives in CLUT_RW) */
typedef struct {
    uint32_t           initialized;
    uint32_t           active_marker; /* 0 = off/stock, 0xC0..0xFE = active bank */
    p6c_lease          active_lease;
    p6c_cache          cache;
    /* Only fully materialized banks are visible to legacy color consumers. */
    a9clut_bank_payload *bank_pool[P6C_BANKS];

    /* Serialized upload staging state */
    uint32_t           upload_active;
    uint32_t           upload_total;
    uint32_t           upload_received;
    p6c_lease          upload_lease;
    uint8_t            stage_buf[A9CLUT_P3_FULL_BYTES];
    uint8_t            published_sha[P6C_BANKS][32];
    a9evf_history      evf;
    struct { uint32_t revision; uint8_t uuid[16]; } recipe[P6C_BANKS];
    uint32_t           active_library; /* 0 unknown; otherwise (slot+1)<<8 | bank */
    a9clut_bank_payload *endpoint_pool[P6C_BANKS]; /* includes deferred banks */
    uint32_t active_serial; /* zero while changing, Off or legacy activation */
    uint32_t last_serial;   /* never reuse in this CP lifetime */

#ifdef A9CLUT_PILOT_RECORD
    /* Only the paired profile budgets space for both banks. Boot resets them. */
    uint32_t record_version;
    uint32_t record_received, record_slice, record_crc;
    uint8_t record_bytes[2][A9CLUT_RECORD_BYTES];
#endif
} a9clut_cp_state;

extern a9clut_cp_state g_a9clut_cp;
typedef struct {
    uint64_t generation;
    uint32_t bank, strength;
    uint8_t content_sha256[32];
    a9clut_library_source source;
} a9clut_cp_selection;
_Static_assert(sizeof(a9clut_cp_selection)==72 && offsetof(a9clut_cp_selection,source)==48,
               "CP library selection");
/* CP-local observation only. No exposure or direct-ST qualification implied. */
int a9clut_cp_read_selection(a9clut_cp_selection *out);
uint32_t a9clut_cp_read_applied_look(a9clut_cp_selection *out);
/* Published endpoints only. The caller must qualify the bank for its
 * invocation and handle deferred_strength before using any non-grid table. */
const a9clut_bank_payload *a9clut_cp_bank_endpoint(uint32_t bank);
/* Read-only link input. NULL until both ILCE-9M3 default branches are known. */
extern const a9clut_st_baseline *const a9clut_cp_fixed_st;

/* External stock CP hooks (provided by cp_gates.S or Unicorn harness stubs) */
extern void *a9clut_cp_malloc(uint32_t size);
extern void  a9clut_cp_free(void *ptr);
extern int32_t a9clut_cp_msg_alloc(uint32_t dst, void **payload, uint32_t size, uint32_t wait);
extern void a9clut_cp_msg_set_source(void *payload, uint32_t src);
extern int32_t a9clut_cp_msg_send(uint32_t dst, void *payload);
extern void a9clut_cp_msg_release(uint32_t dst, void *payload);
extern int32_t a9clut_cp_msg_size(const void *msg);
extern void  a9clut_cp_cc1_delta_helper(int16_t out8[8], void *ctx);

/* Boot */
void    a9clut_cp_boot_init(void);
void    a9m3_cp_uipc_v4_boot_init(void);
int32_t a9m3_cp_uipc_v4_handle(const uint8_t *msg, int32_t msg_size);
#ifdef A9OG_MOVIE_FRAMEWORK
void    a9og_cp_boot_init(void);
int32_t a9og_cp_rpc_handle(const void *msg, int32_t msg_size, uint32_t msg_src);
#endif
#ifdef A9PHOTO_INLINE_RESEARCH
void a9photo_dir_retire(void);
#endif

/* RPC handler (called from 0x38E2AC hook when api_id == 0x41F0) */
int32_t a9clut_cp_rpc_dispatch(const void *msg, uint32_t msg_src);

/* Color consumer gates (return 1 if handled custom, 0 to fall through to stock) */
void a9clut_cp_expand_cc1(int16_t out24[24], const int16_t src[24], void *ctx);
int32_t a9clut_cp_cc1_gate(int16_t out24[24], uint32_t color_id, void *ctx, uint32_t is_live);
int32_t a9clut_cp_blk13_gate(int16_t *out, uint32_t mode, void *ctx, uint32_t color_id);
/* Called only for a custom marker with a non-null descriptor. */
void a9clut_cp_set_custom_grid(void *fp, uint8_t *desc, uint32_t color_id);

#endif /* A9CLUT_CP_ENGINE_H */
