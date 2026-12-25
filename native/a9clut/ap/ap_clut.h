#ifndef A9CLUT_AP_CLUT_H
#define A9CLUT_AP_CLUT_H

#include <stddef.h>
#include <stdint.h>
#include "a9clut_abi.h"
#include "a9clut_proto.h"
#include "p4_json.h"
#include "p4_library.h"

/* ============================================================================
 * Sony A9M3 (4.00) AP Backend, Worker & UI Shared Contract (AArch64 PIC)
 * ============================================================================ */

enum a9clut_req_kind {
    A9CLUT_REQ_NONE         = 0u,
    A9CLUT_REQ_BOOT_RESTORE = 1u,
    A9CLUT_REQ_PREVIEW      = 2u,
    A9CLUT_REQ_COMMIT       = 3u,
    A9CLUT_REQ_OFF          = 4u,
    A9CLUT_REQ_SCAN         = 5u,
    A9CLUT_REQ_IMPORT       = 6u,
    A9CLUT_REQ_DELETE       = 7u,
    A9CLUT_REQ_QUIESCE      = 8u,
    A9CLUT_REQ_REVERT       = 9u,   /* explicit MENU cancel: preview durable selection */
    A9CLUT_REQ_METADATA     = 10u,  /* recover menu metadata without writing or contacting CP */
    A9CLUT_REQ_IMPORT_EMPTY = 11u   /* manager chose a vacant slot, not Replace */
};

enum a9clut_worker_state {
    A9CLUT_WST_IDLE    = 0u,
    A9CLUT_WST_RUNNING = 1u,
    A9CLUT_WST_DONE    = 2u,
    A9CLUT_WST_ERROR   = 3u
};

/* A native refresh was queued; custom CP table state is not confirmed.
 * For COMMIT/OFF, the requested library index change has been saved. */
enum { A9CLUT_NATIVE_ONLY = 2, A9CLUT_TABLES_FULL = 3 };
static inline int a9clut_partial_result(int32_t rc) {
    return rc == A9CLUT_NATIVE_ONLY || rc == A9CLUT_TABLES_FULL;
}
/* Only a selector action uses the displayed index generation. Model writes
 * outside the page deliberately resolve the current durable slot instead. */
enum { A9CLUT_REQ_FROM_SELECTOR = 0x100u };

typedef struct {
    uint32_t     kind;
    uint32_t     session;          /* power session when the caller submitted this request */
    uint32_t     gen;
    uint32_t     slot;
    uint32_t     candidate_idx;
    union { uint32_t delete_mask; uint32_t check_generation; };
    uint32_t     card_index;
    p6_settings  settings;
    uint32_t     use_saved_settings;
} a9clut_worker_req;

/* Called by the single storage writer after recovery, before any import I/O. */
static inline int32_t a9clut_import_request(p4l_context *ctx, const a9clut_worker_req *req) {
    if (req->kind == A9CLUT_REQ_IMPORT_EMPTY) {
        if (!ctx->ready || req->slot >= P4L_SLOTS) return P4L_ARGUMENT;
        if (ctx->current.mask & (1u << req->slot)) return P4L_CHANGED;
    }
    return p4_library_import(ctx, req->candidate_idx, req->slot);
}

typedef struct {
    uint32_t     initialized;
    uint32_t     lock;
    uint32_t     rpc_seq;
    uint32_t     active_marker;     /* 0 = off/stock, 0xC0..0xFE = active custom marker */
    uint32_t     active_slot;       /* 0..15 or P4L_OFF_SLOT (16) */
    uint32_t     cp_synced;         /* 0 until CP PING/upload verified after boot/resume */
    int16_t      active_adj[8];     /* effective 8 native Creative Look params */
    p6_settings  active_settings;   /* current preview/active delta[8] + strength */

    /* Async request slot (generation-coalesced for smooth preview scrolling) */
    uint32_t     req_pending;
    uint32_t     req_gen_counter;
    uint32_t     worker_state;
    int32_t      last_error;
    a9clut_worker_req pending_req;

    /* Library context (heap-allocated on init to keep AP RW compact) */
    p4l_context *lib_ctx;
    uint32_t     selected_card;

    /* Lock-free GUI metadata cache & single-flight native async worker flag */
    uint32_t     worker_queued;
    uint32_t     cached_mask;
    uint32_t     cached_committed_slot;
    p6_settings  cached_settings[P4L_SLOTS];
    int16_t      cached_defaults[P4L_SLOTS][8];
    uint32_t     cp_session;  /* changes on standby even if CP bank IDs restart */
    uint32_t     active_session;
    uint64_t     active_generation;
    uint32_t     metadata_valid;    /* a verified snapshot, including a genuinely empty one */
    char         cached_names[P4L_SLOTS][sizeof(((p4l_identity *)0)->name)];
#ifndef A9CLUT_NATIVE_SCALARS
    uint8_t active_content_sha256[32];
    uint32_t active_strength;
    uint32_t active_revision;
    uint8_t active_uuid[16];
#endif
    uint32_t cached_generation;
} a9clut_ap_state;

a9clut_ap_state *a9clut_ap_get_state(void);

/* Stock A9M3 AP symbols (resolved in ap_layout.ld / Unicorn stubs) */
extern uintptr_t a9clut_get_aslr_base(void);
extern void     *clut_malloc(size_t sz);
extern void      clut_free(void *p);
extern int       clut_usleep(uint32_t usec);
extern void     *clut_native_manager_get(void);
extern void      clut_native_base_construct(void *job);
extern void      clut_native_base_destroy(void *job);
extern void      clut_native_sized_delete(void *job, size_t sz);
extern void      clut_native_empty_cancel(void);
extern void      clut_native_empty_finish(void);
extern void      clut_native_register(void *manager, void *job, uint32_t seq_kind, int a3, int a4);
extern uint8_t  *clut_native_media_get(void);
extern int       clut_find_first(const char *pattern, void *fileinfo);
extern int       clut_find_next(void *fileinfo);
extern int       clut_fsys_open(const char *path, uint32_t mode, uint64_t *handle);
extern int       clut_fsys_read(uint64_t handle, void *buf, size_t n, size_t *got);
extern int       clut_fsys_close(uint64_t handle);
extern void      clut_exec_infra_cmd(uint32_t mq_id, const void *req, size_t req_len,
                                     uint16_t api_id, void *reply, size_t reply_len);
extern void      clut_orig_leaf_402f(void *request, void *out_status);
extern void      clut_orig_capture_cmd(void *a0, void *a1);

/* Ports builder (ap_sd_ports.c) */
void    a9clut_ap_fill_ports(p4l_ports *ports, uint32_t *card_index_ptr);
int32_t a9clut_ap_recover_metadata(p4l_context *ctx);

/* IPC & Worker API (ap_ipc_worker.c) */
int32_t a9clut_ap_backend_init(void);
int32_t a9clut_ap_ipc_ping(uint32_t *out_active_marker);
/* Fresh diagnostic RPC; independent of the worker's once-per-session probe. */
int32_t a9clut_ap_read_cp_build_id(uint8_t out[16]);
/* Last identity check by the look worker during this power session.
 * Never sends a request or waits for a writer. Only valid IDs fill out. */
enum { A9CP_ID_UNKNOWN, A9CP_ID_UNAVAILABLE, A9CP_ID_MATCH, A9CP_ID_OTHER,
       A9CP_ID_NOT_READY, A9CP_ID_REJECTED, A9CP_ID_EMPTY };
unsigned a9clut_ap_cached_cp_id(uint8_t out[16]);
extern const volatile uint8_t a9clut_expected_cp_id[16];
int32_t a9clut_ap_ipc_upload(const p4_json_result *res, const p6_settings *st,
                             uint32_t activate, uint32_t *out_bank,
                             uint32_t *out_marker, uint64_t *out_gen);
int32_t a9clut_ap_ipc_off(void);

/* Effective values in Creative Look order. Returns 1 on a coherent copy,
 * 0 (out unchanged) to use stock. Neither reader locks, retries or does I/O. */
int a9clut_ap_read_native_preview(int16_t out[8]);
/* True for a temporary preview, including previewing Off. */
int a9clut_ap_native_preview_staged(void);
/* Power callback arms only; ordinary still/live dispatch schedules storage work. */
void a9clut_arm_saved_restore(void);
void a9clut_note_direct_st_ready(void);
void a9clut_schedule_saved_restore(void);
int  a9clut_session_needs_quiesce(void);
void a9clut_ap_power_on_diag(void);
void a9clut_ap_power_off_diag(void);

uint32_t a9clut_worker_submit(uint32_t kind, uint32_t slot, uint32_t cand_or_mask,
                              uint32_t card_idx, const p6_settings *st);
int32_t  a9clut_library_poll(uint32_t ticket, int32_t *result);
/* Combined selector only: arm failure recovery for this exact accepted save. */
int a9clut_arm_save_exit(uint32_t ticket);
int32_t  a9clut_ap_get_snapshot(p4l_snapshot *out);
int32_t  a9clut_ap_get_candidates(uint32_t first, uint32_t count,
                                  p4l_candidate *out, uint32_t *total);

/* Color & Lifecycle Hooks (ap_color_hooks.c) */
void     a9clut_hook_leaf_402f(void *request, void *out_status);
void     a9clut_hook_capture_cmd(void *a0, void *a1);
void     a9clut_hook_power_resume(void);
void     a9clut_hook_power_on(void);
void     a9clut_hook_power_off(void);
void     a9clut_hook_power_quiesce(void);

/* ---------- M4 AP Native Menu, 0xC6/0xC7 UI & scr7246 Coordinator ---------- */

/* Sony A9M3 verified UI event IDs dispatched via controller vtable[2](ctrl, msg, event)
 * Verified against scr7036_0030 (0x1B3D2F4) & scr7036_0031 (0x1B3D94C) dispatch tables. */
#define A9CLUT_EVT_KEY_UP           0x02010000u
#define A9CLUT_EVT_KEY_UP_REP       0x02010002u
#define A9CLUT_EVT_KEY_DOWN         0x02010003u
#define A9CLUT_EVT_KEY_DOWN_REP     0x02010005u
#define A9CLUT_EVT_KEY_LEFT         0x02010006u
#define A9CLUT_EVT_KEY_LEFT_REP     0x02010008u
#define A9CLUT_EVT_KEY_RIGHT        0x02010009u
#define A9CLUT_EVT_KEY_RIGHT_REP    0x0201000Bu
#define A9CLUT_EVT_KEY_OK           0x0201000Cu
#define A9CLUT_EVT_KEY_MENU         0x0201000Fu
#define A9CLUT_EVT_DIAL_CW          0x0201004Cu
#define A9CLUT_EVT_DIAL_CCW         0x0201004Du
#define A9CLUT_EVT_DIAL_CW_2        0x02050000u
#define A9CLUT_EVT_DIAL_CCW_2       0x02050001u
#define A9CLUT_EVT_DIAL_CW_3        0x03010010u
#define A9CLUT_EVT_DIAL_CCW_3       0x03010011u
#define A9CLUT_EVT_DIAL_SUB_CW      0x0201004Eu
#define A9CLUT_EVT_DIAL_SUB_CCW     0x0201004Fu
#define A9CLUT_EVT_DIAL_SUB_CW_2    0x02050002u
#define A9CLUT_EVT_DIAL_SUB_CCW_2   0x02050003u
#define A9CLUT_EVT_TOUCH_LIST_SEL   0x020F0001u /* type-4: m[4]=9, m[5]=0xC6, m[6]=0..16 */
#define A9CLUT_EVT_TOUCH_WIDGET     0x03010002u /* also 0x0201003E / 0x02130012 */
#define A9CLUT_EVT_TOUCH_WIDGET_2   0x0201003Eu
#define A9CLUT_EVT_PCM_POWER_OFF    0x03000001u
#define A9CLUT_EVT_PCM_STANDBY      0x03000002u

#define A9CLUT_DETAIL_CELL_COUNT    9u  /* 0..7 = 8 native Creative Look params, 8 = Strength 10..100% */
#define A9CLUT_DETAIL_CELL_STRENGTH 8u
#define A9CLUT_DETAIL_HITBOX_FIRST  80u /* No.80..No.88 touch hitboxes in 0xC7 */
#define A9CLUT_DETAIL_HITBOX_LAST   88u
#define A9CLUT_DETAIL_WIDGET_BACK   17u /* [17] No3_ReturntoList in 0xC7 (also accept 3) */
#define A9CLUT_LIST_WIDGET_VLIST    9u  /* [9] No4_Verticallist in 0xC6 */

enum a9clut_ui_mode {
    A9CLUT_UIM_INACTIVE     = 0u,
    A9CLUT_UIM_CL_LIST      = 1u, /* 0xC7 selector active */
    A9CLUT_UIM_CL_DETAIL    = 2u, /* 0xC6 8+1 detail editor active */
    A9CLUT_UIM_SCR_SLOTS    = 3u, /* 0x156 16-slot manager active */
    A9CLUT_UIM_SCR_ACTION   = 4u, /* 0x147 slot action active */
    A9CLUT_UIM_SCR_CARD     = 5u, /* 0x145 card select active */
    A9CLUT_UIM_SCR_SCAN     = 6u, /* 0x298 scanning SD */
    A9CLUT_UIM_SCR_FILES    = 7u, /* 0x154 LUT JSON file picker active */
    A9CLUT_UIM_SCR_CONFIRM  = 8u, /* 0x15D import / delete-slot confirm */
    A9CLUT_UIM_SCR_DELALL   = 9u, /* 0x161 delete-all confirm */
    A9CLUT_UIM_SCR_SAVING   = 10u /* 0x298/0x29A import/delete wait */
};

enum a9clut_ui_transition {
    A9CLUT_UI_IDLE, A9CLUT_UI_NAVIGATING, A9CLUT_UI_CLOSING, A9CLUT_UI_PRESENTING
};
enum a9clut_selector_status {
    A9CLUT_SEL_READY, A9CLUT_SEL_LOADING, A9CLUT_SEL_FAILED,
    A9CLUT_SEL_SAVING, A9CLUT_SEL_SAVED, A9CLUT_SEL_SAVE_FAILED,
    A9CLUT_SEL_WAIT_WRITE, A9CLUT_SEL_REFUSED
};

typedef struct {
    uint32_t     mode;
    uint32_t     scene;             /* 0xC7, 0xC6, or active scr7246 scene */
    uint32_t     transition;
    uint32_t     focused_slot;      /* 0..15 or P4L_OFF_SLOT (16) */
    uint32_t     saved_slot;        /* pre-entry active slot for MENU cancel restore */
    p6_settings  edit_settings;     /* live edited 8 deltas + strength (10..100), 20 B */
    p6_settings  saved_settings;    /* pre-entry settings for MENU cancel restore, 20 B */
    int16_t      slot_defaults[8];  /* author default_adjustments of focused slot, 16 B */
    uint32_t     detail_cell;       /* 0..8 (0..7 native params, 8 strength) */
    uint32_t     occupied_mask;     /* bitmask of occupied slots (bits 0..15) */
    uint32_t     scr_slot;          /* selected slot 0..15 in scr7246 0008 */
    uint32_t     scr_card;          /* 0 or 1 */
    uint32_t     scr_file_row;      /* selected candidate index in 0004 */
    uint32_t     scr_cand_count;
    uint32_t     scr_action_delete; /* 0 = import, 1 = delete slot */
    uint32_t     preview_count;     /* diagnostic/test counter */
    uint32_t     commit_count;
    uint32_t     cancel_count;
    uint32_t     blocked_right_cnt; /* counts blocked RIGHT on Off/empty in 0xC7 */
    uint32_t     native_row;        /* setter result during one native navigation event */
    uint32_t     selector_status;
    uint32_t     metadata_ticket;
    uint32_t     entry_rpc_seq;     /* storage-only work does not disturb the runtime look */
    char         focused_name[sizeof(((p4l_identity *)0)->name)];
    uint32_t shown_generation, save_ticket;
    uint32_t preview_ticket, preview_failed;
} a9clut_ui_state;

a9clut_ui_state *a9clut_ui_get_state(void);
void a9clut_ui_load_slot_settings(a9clut_ui_state *, uint32_t slot);
int32_t a9clut_selector_read_cache(a9clut_ui_state *); /* OK, BUSY (slot writer), or UNCERTAIN */
void a9clut_metadata_drop_ticket(uint32_t ticket);
void a9clut_storage_drop_ticket(uint32_t ticket);
uint32_t         a9clut_ui_cl_is_active(void);
uint32_t         a9clut_ui_scr7246_is_active(void);
int32_t          a9clut_ui_open_selector(void);
int32_t          a9clut_ui_enter_detail(void);
void             a9clut_ui_close_selector(int commit);
void             a9clut_ui_queue_preview(a9clut_ui_state *ui);
uint32_t         a9clut_ui_detail_hitbox_visible(uint32_t widget_idx);

/* Chained & direct M4 UI hooks (ap_ui_dispatch.c) */
int32_t   a9clut_hook_c6_dispatch(void *ctrl, const void *msg, uint32_t event);
int32_t   a9clut_hook_c7_dispatch(void *ctrl, const void *msg, uint32_t event);
void      a9clut_hook_c6_pres_update(void *presenter);
void      a9clut_hook_c7_pres_update(void *presenter);
uintptr_t a9clut_hook_menu_route(void *controller, const uint32_t *scene,
                                 const uint32_t *secondary, const uint32_t *third);
int32_t   a9clut_hook_pcm_process_event(void *pcm, const void *evt);

/* Chained scr7246 hooks (forward transparently to a9csnd when !a9clut_ui_scr7246_is_active()) */
void a9clut_hook_slot_list_pres_update(void *presenter);
int  a9clut_hook_slot_list_up(void *controller, const void *msg);
int  a9clut_hook_slot_list_down(void *controller, const void *msg);
int  a9clut_hook_slot_list_touch0(void *controller, const void *msg);
int  a9clut_hook_slot_list_touch1(void *controller, const void *msg);
int  a9clut_hook_slot_list_confirm(void *controller, const void *msg);
int  a9clut_hook_slot_list_cancel(void *controller, const void *msg);
int  a9clut_hook_slot_action_confirm(void *controller, const void *msg);
int  a9clut_hook_slot_action_cancel(void *controller, const void *msg);
int  a9clut_hook_card_confirm(void *controller, const void *msg);
int  a9clut_hook_card_cancel(void *controller, const void *msg);
void a9clut_hook_file_pres_update(void *presenter);
int  a9clut_hook_file_confirm(void *controller, const void *msg);
int  a9clut_hook_file_cancel(void *controller, const void *msg);
int  a9clut_hook_file_exit(void *controller, const void *msg);
void a9clut_hook_confirm_pres_update(void *presenter);
int  a9clut_hook_confirm_ok(void *controller, const void *msg);
int  a9clut_hook_confirm_cancel(void *controller, const void *msg);
int  a9clut_hook_wait_tick(void *controller);
void a9clut_hook_delall_pres_update(void *presenter);
int  a9clut_hook_delall_ok(void *controller, const void *msg);
int  a9clut_hook_delall_wait_tick(void *controller);

/* Menu callbacks (ap_menu_tables.c) */
uint32_t a9clut_menu_always_avail(void);
uint32_t a9clut_menu_not_blocked(void);
uint32_t a9clut_menu_select_getter(void);
void     a9clut_menu_select_setter(uint32_t val);

/* Stock & chain targets resolved in ap_layout.ld / a9csnd_chain.ld */
extern uint32_t *clut_native_menu_mid(void);
extern uint32_t *clut_native_c6_opt_id(void);
extern uint32_t  clut_native_controller_state(void *ctrl_state);
extern void     *clut_native_text_item(void **ref);
extern void     *clut_native_dialog_widget(void **ref);
extern void      clut_native_assign_text(void *slot, const char *utf8);
extern void      clut_native_init_text_slot(void *slot);
extern uint32_t *clut_0008_selected_row(void);
extern uint32_t *clut_0004_selected_row(void);
extern uint32_t *clut_0004_file_count1(void);
extern uint32_t *clut_0004_file_count2(void);

extern int32_t   clut_orig_c6_dispatch(void *ctrl, const void *msg, uint32_t event);
extern int32_t   clut_orig_import_wait_dispatch(void *ctrl, const void *msg, uint32_t event);
extern int32_t   clut_orig_delete_wait_dispatch(void *ctrl, const void *msg, uint32_t event);
extern int32_t   clut_orig_c7_dispatch(void *ctrl, const void *msg, uint32_t event);
extern void      clut_orig_c6_pres_update(void *presenter);
extern void      clut_orig_c7_pres_update(void *presenter);
extern int32_t   clut_orig_pcm_process_evt(void *pcm, const void *evt);
extern uintptr_t clut_original_menu_route(void *c, const uint32_t *s, const uint32_t *b, const uint32_t *t);
extern void      clut_orig_slot_list_pres_update(void *p);
extern void      clut_orig_file_pres_update(void *p);
extern void      clut_orig_confirm_pres_update(void *p);
extern void      clut_orig_delall_pres_update(void *p);
extern int       clut_orig_slot_list_up(void *c, const void *m);
extern int       clut_orig_slot_list_down(void *c, const void *m);
extern int       clut_orig_slot_list_touch0(void *c, const void *m);
extern int       clut_orig_slot_list_touch1(void *c, const void *m);
extern int       clut_orig_slot_list_cancel(void *c, const void *m);

/* Chained a9csnd (or stock fallback in standalone) symbols */
extern uintptr_t clut_chain_menu_route(void *c, const uint32_t *s, const uint32_t *b, const uint32_t *t);
extern void      clut_chain_slot_list_pres_update(void *p);
extern int       clut_chain_slot_list_up(void *c, const void *m);
extern int       clut_chain_slot_list_down(void *c, const void *m);
extern int       clut_chain_slot_list_touch0(void *c, const void *m);
extern int       clut_chain_slot_list_touch1(void *c, const void *m);
extern int       clut_chain_slot_list_confirm(void *c, const void *m);
extern int       clut_chain_slot_list_cancel(void *c, const void *m);
extern int       clut_chain_slot_action_confirm(void *c, const void *m);
extern int       clut_chain_slot_action_cancel(void *c, const void *m);
extern int       clut_chain_card_confirm(void *c, const void *m);
extern int       clut_chain_card_cancel(void *c, const void *m);
extern void      clut_chain_file_pres_update(void *p);
extern int       clut_chain_file_confirm(void *c, const void *m);
extern int       clut_chain_file_cancel(void *c, const void *m);
extern int       clut_chain_file_menu(void *c, const void *m);
extern void      clut_chain_confirm_pres_update(void *p);
extern int       clut_chain_confirm_ok(void *c, const void *m);
extern int       clut_chain_confirm_cancel(void *c, const void *m);
extern int       clut_chain_wait_tick(void *c);
extern void      clut_chain_delall_pres_update(void *p);
extern int       clut_chain_delall_ok(void *c, const void *m);
extern int       clut_chain_delall_wait_tick(void *c);

#endif /* A9CLUT_AP_CLUT_H */
