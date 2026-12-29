#ifndef A9OG_AP_MENU_H
#define A9OG_AP_MENU_H

#include <stdint.h>
#include <stddef.h>
#include "og_proto.h"
#include "ap_og_tables.h"

/* ============================================================================
 * Sony ILCE-9M3 (4.00) AP Movie Settings -> Record Setting OG Controller
 *
 * Real Sony Movie Settings path (Screen 0x00, Key 0x23 -> Record Setting):
 *   - 10 target 4K leaves: 0x2D, 0x2E, 0x30, 0x31, 0x32, 0x38..0x3C
 *   - 12 4:2:2-only OG options: 0x1439..0x1444 (9 UXC labels 0x0200AB88..0x0200AB90)
 *   - 16 valid 4:2:2 10bit Format x Rate x Bitrate tuples (HS/S/S-I 4K x 24/25/30/50/60p)
 *   - Stock 16:9 options remain 100% untouched; OG selections write stock raw_val
 *     to Sony's model, arm CP (0x41F1) + libmpr.so (seqlock @ 0x00459980), and
 *     project selected_option() back to the OG option ID for list + summary UI.
 * ============================================================================ */

/* Packed Sony menu option record (0xB0 B) */
typedef struct __attribute__((packed)) {
    uint32_t option_id;
    uint32_t label_id;
    uint8_t  tail[0xA8];
} a9og_option_rec_t;

_Static_assert(sizeof(a9og_option_rec_t) == 0xB0u, "Sony option record must be 0xB0 bytes");

/* Camera environment snapshot read via verified ILCE-9M3 4.00 model getters */
typedef struct {
    uint32_t file_fmt;     /* 0x0284FEF4/FF08 (0x7b8ecc8/cd0): 6=HS 4K, 7=S 4K, 9=S-I 4K */
    uint32_t frame_rate;   /* Per-format 0x0284FF6C/94/E4: 0=59.94, 1=50, 2=29.97, 3=25, 4=23.98 */
    uint32_t ntsc_pal;     /* 0x0278D1B0: 0=NTSC, 1=PAL */
    uint32_t apsc_setting; /* 0x02778524: 0=On, 1=Auto, 2=Off */
    uint32_t imager_size;  /* 0x0276B8E4: 0=Full Frame, 1=APS-C/S35 */
    uint32_t movie_is;     /* 0x02779D18: 1=DynActive, 2=Active, 3=Standard, 4=Off */
    uint32_t proxy_rec;    /* 0x02778470: 0=On, 1=Off, 2='-' */
} a9og_live_env_t;

#define A9OG_PERSIST_MAGIC   0x3150474Fu /* "OGP1" LE */
#define A9OG_PERSIST_VERSION 1u
#define A9OG_PERSIST_DIR     "/setting/clut"
#define A9OG_PERSIST_PATH    "/setting/clut/og_state.bin"

/* Durable /setting/clut/og_state.bin record (32 B, zero touch to Sony Backup.bin) */
typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t og_enabled;
    uint16_t leaf_key;
    uint16_t og_id;
    uint16_t stock_id;
    uint16_t cp_drive;
    uint8_t  file_fmt;
    uint8_t  raw_frame;
    uint8_t  pal;
    uint8_t  ss_profile;
    uint32_t tuple_idx;
    uint32_t checksum;
} a9og_persist_t;

_Static_assert(sizeof(a9og_persist_t) == 32u, "OG persist record must be 32 bytes");

/* Volatile AP Open Gate controller state (keep og_enabled at exact offset 26) */
typedef struct {
    uint32_t initialized;
    uint32_t seq;
    uint32_t session_id;
    uint32_t cp_generation;
    uint16_t cp_boot_epoch;
    uint16_t active_leaf;
    uint16_t active_stock_id;
    uint16_t active_og_id;
    uint16_t active_drive;
    uint8_t  og_enabled;
    uint8_t  active_tuple_idx;
    uint8_t  in_og_tx;
    uint8_t  mpr_bound;
    uint8_t  cp_slot70_ready;
    uint8_t  last_err; /* 0=ok, 1=tuple_miss, 2=mpr_fail, 3=cp_rpc_fail */
    uintptr_t mpr_base;
    uint32_t mpr_seq;
    uint8_t  restore_pending;
    uint8_t  restoring;
    uint8_t  pad[2];
} a9og_ap_state_t;

extern a9og_option_rec_t a9og_rec_options[A9OG_ALIAS_COUNT];

/* Lifecycle, persistence restore & startup T2 record materialization */
void             a9og_ap_init(void);
void             a9og_ap_quiesce(void);
void             a9og_ap_restore_saved(int trigger_reconfig);
void             a9og_ap_prepare_t2_records(void);
a9og_ap_state_t *a9og_ap_get_state(void);

/* Lookup & eligibility helpers (unit-testable on host) */
const a9og_alias_entry_t *a9og_find_alias_by_og(uint32_t og_id);
const a9og_alias_entry_t *a9og_find_alias_by_source(uint32_t leaf_key, uint32_t src_id);
int                       a9og_is_target_leaf(uint32_t key);
int                       a9og_env_eligible(const a9og_live_env_t *env);
int                       a9og_find_tuple(const a9og_live_env_t *env, uint32_t og_id);
void                      a9og_ap_revalidate_or_disarm(void);

/* 9 Sony AP UI dispatcher hooks (called from ap_control_hooks.S / appFw.so) */
uint32_t a9og_hook_list(void *util, uint32_t key, uint32_t *ids, int32_t capacity);
void     a9og_hook_select_by_id(void *util, uint32_t option_id);
void     a9og_hook_commit_by_id(void *util, uint32_t option_id);
uint32_t a9og_hook_opt2raw(void *util, uint32_t option_id);
uint32_t a9og_hook_selected_option(void *util, uint32_t key);
void     a9og_hook_raw_only(void *util, uint32_t key, uint32_t raw_val);
void     a9og_hook_cb88(uint32_t option_id);
uint32_t a9og_hook_is_leaf_prohibited(void *util, uint32_t key);
uint32_t a9og_hook_is_opt_prohibited(void *util, uint32_t option_id);

/* Transport & platform hooks (weakly overridable for host/Unicorn tests) */
extern int32_t  a9og_ap_rpc_send_sync(const a9og_rpc_req *req, a9og_rpc_reply *rep);
extern void     a9og_ap_sample_env(a9og_live_env_t *out);
extern int      a9og_ap_mpr_write_ctrl(const a9og_tuple_entry_t *t, uint32_t enable, uint32_t session_id);
extern int      a9og_ap_persist_save(const a9og_persist_t *rec);
extern int      a9og_ap_persist_load(a9og_persist_t *out);
extern uint32_t a9og_orig_list(void *util, uint32_t key, uint32_t *ids, int32_t capacity);
extern void     a9og_orig_select_by_id(void *util, uint32_t option_id);
extern void     a9og_orig_commit_by_id(void *util, uint32_t option_id);
extern uint32_t a9og_orig_opt2raw(void *util, uint32_t option_id);
extern uint32_t a9og_orig_selected_option(void *util, uint32_t key);
extern void     a9og_orig_raw_only(void *util, uint32_t key, uint32_t raw_val);
extern void     a9og_orig_cb88(uint32_t option_id);
extern uint32_t a9og_orig_is_leaf_prohibited(void *util, uint32_t key);
extern uint32_t a9og_orig_is_opt_prohibited(void *util, uint32_t option_id);

#endif /* A9OG_AP_MENU_H */
