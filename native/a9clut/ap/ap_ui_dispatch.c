#include "ap_clut.h"
#include "p6_blend.h"

extern void *memset(void *dst, int c, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);

/* ============================================================================
 * Sony A9M3 (4.00) AP Creative Look 0xC6/0xC7 UI & Shared scr7246 Coordinator
 *
 * Verified A9M3 4.00 scene mapping:
 *   - 0xC6 (scr7036_0029, 34 widgets, No4_Verticallist): Custom Look LIST
 *   - 0xC7 (scr7036_0030, 107 widgets, 8-param grid):    Custom Look 8+1 DETAIL
 *   - scr7246 (0x156/0x147/0x145/0x154/0x15D/0x161/0x298/0x29A): Import/Delete
 *     with 100% transparent chaining to a9csnd whenever !a9clut_ui_scr7246_is_active()
 *
 * - Off-stack p4l_snapshot (g_ui_snap_buf in .bss) -> tiny UI stack footprint
 * - Real verified Sony A9M3 event IDs (0x02010000 UP .. 0x0201000F MENU,
 *   0x020F0001 No4_Verticallist touch, 0x03010002 widget touch)
 * ============================================================================ */

static a9clut_ui_state g_a9clut_ui;
static p4l_snapshot    g_ui_snap_buf; /* off-stack (5.7 KiB) */
static p6_settings detail_entry_settings;
static uint32_t detail_save_pending;
static void ui_summary(uint8_t *view,unsigned index,const a9clut_ui_state *ui);
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
/* UI thread only. Retain a receipt, never the controller or borrowed msg. */
static uint32_t exited_save, exited_slot, reopened_save;
static uint32_t reopened_notice;
#endif

a9clut_ui_state *a9clut_ui_get_state(void) {
    return &g_a9clut_ui;
}

uint32_t a9clut_ui_cl_is_active(void) {
    uint32_t m = __atomic_load_n(&g_a9clut_ui.mode, __ATOMIC_ACQUIRE);
    return (m == A9CLUT_UIM_CL_LIST || m == A9CLUT_UIM_CL_DETAIL) ? 1u : 0u;
}

uint32_t a9clut_ui_scr7246_is_active(void) {
    uint32_t m = __atomic_load_n(&g_a9clut_ui.mode, __ATOMIC_ACQUIRE);
    return (m >= A9CLUT_UIM_SCR_SLOTS && m <= A9CLUT_UIM_SCR_SAVING) ? 1u : 0u;
}

/* ---------- Helpers: Native Slot Index & Sony Controller Routing ---------- */

static void ui_route_scene(void *controller, uint32_t scene) {
    void *router;
    uintptr_t *vt;
    if (!controller) return;
    router = *(void **)((uint8_t *)controller + 0x170);
    if (!router) return;
    vt = *(uintptr_t **)router;
    if (!vt || !vt[0]) return;
    ((void (*)(void *, void *, const uint32_t *))vt[0])(
        router, (uint8_t *)controller + 0x168, &scene);
}

static void ui_route_pop_to(void *controller, uint32_t scene) {
    void *router;
    uintptr_t *vt;
    uint32_t invalid_scn = A9CLUT_SCENE_INVALID;
    if (!controller) return;
    router = *(void **)((uint8_t *)controller + 0x170);
    if (!router) return;
    vt = *(uintptr_t **)router;
    if (!vt || !vt[3]) return;
    ((void (*)(void *, void *, const uint32_t *, const uint32_t *, uint32_t, uint32_t))vt[3])(
        router, (uint8_t *)controller + 0x168, &scene, &invalid_scn, 1u, 1u);
}

static void ui_route_back(void *controller) {
    void *router;
    uintptr_t *vt;
    if (!controller) return;
    router = *(void **)((uint8_t *)controller + 0x170);
    if (!router) return;
    vt = *(uintptr_t **)router;
    if (!vt || !vt[4]) return;
    ((void (*)(void *, void *))vt[4])(router, (uint8_t *)controller + 0x168);
}

static void set_dialog_text(uint8_t *view, uint32_t view_off, const char *utf8) {
    void *ref;
    uint8_t *w;
    if (!view || !utf8) return;
    ref = view + view_off;
    w = (uint8_t *)clut_native_dialog_widget(&ref);
    if (!w) return;
    *(uint32_t *)(w + 0x30) = A9CLUT_TXT_FMT_V1;
    int32_t *count = (int32_t *)(w + 0x33c);
    if (*count < 1) *count = 1; /* v2..v5 may already be present */
    /* assign_text lazily initializes v1 and copies the bytes. */
    clut_native_assign_text(w + 0x58, utf8);
}

static void fmt_slot_label(char out[129], uint32_t slot, const char *name) {
    size_t i = 8u, n = 0u;
    out[0] = 'L'; out[1] = 'U'; out[2] = 'T'; out[3] = ' ';
    out[4] = (char)('0' + ((slot + 1u) / 10u));
    out[5] = (char)('0' + ((slot + 1u) % 10u));
    out[6] = ':'; out[7] = ' ';
    if (!name || !name[0]) name = "(Empty)";
    while (name[n] && i + n < 128u) {
        out[i + n] = name[n];
        n++;
    }
    out[i + n] = '\0';
}

#ifdef A9CLUT_NATIVE_SCALARS
static void fmt_signed_int(char out[16], int32_t v) {
    uint32_t pos = 0u;
    uint32_t u;
    if (v > 0) { out[pos++] = '+'; u = (uint32_t)v; }
    else if (v < 0) { out[pos++] = '-'; u = (uint32_t)(-v); }
    else { out[0] = '0'; out[1] = '\0'; return; }
    if (u >= 100u) { out[pos++] = (char)('0' + (u / 100u)); u %= 100u; out[pos++] = (char)('0' + (u / 10u)); u %= 10u; }
    else if (u >= 10u) { out[pos++] = (char)('0' + (u / 10u)); u %= 10u; }
    out[pos++] = (char)('0' + u);
    out[pos] = '\0';
}

#endif
static void fmt_strength_pct(char out[16], uint32_t pct) {
    uint32_t pos = 0u;
    if (pct >= 100u) { out[pos++] = '1'; out[pos++] = '0'; out[pos++] = '0'; }
    else if (pct >= 10u) { out[pos++] = (char)('0' + (pct / 10u)); out[pos++] = (char)('0' + (pct % 10u)); }
    else { out[pos++] = (char)('0' + pct); }
    out[pos++] = '%';
    out[pos] = '\0';
}

/* ---------- Helper: Clamp 8+1 Settings & Refresh Occupied Mask ---------- */

static void clamp_ui_settings(p6_settings *st, const int16_t defaults[8]) {
    int16_t eff[8];
    uint32_t i;
    a9clut_compute_effective_adj(defaults, st->delta, eff);
    for (i = 0u; i < 8u; ++i) {
        st->delta[i] = (int16_t)(eff[i] - defaults[i]);
    }
    if (st->strength < 10u) st->strength = 10u;
    if (st->strength > 100u) st->strength = 100u;
    st->strength = (uint16_t)(((st->strength + 5u) / 10u) * 10u);
    if (st->strength < 10u) st->strength = 10u;
    if (st->strength > 100u) st->strength = 100u;
    st->reserved = 0u;
}

static void ui_load_slot_settings(a9clut_ui_state *ui, uint32_t slot) {
#ifndef A9CLUT_LIBRARY_ONLY
    a9clut_ui_load_slot_settings(ui, slot);
    if (slot < P4L_SLOTS && (ui->occupied_mask & (1u << slot)))
        clamp_ui_settings(&ui->edit_settings, ui->slot_defaults);
#else
    (void)ui; (void)slot;
#endif
}

static int ap_is_already_off_idle(const a9clut_ap_state *ap) {
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
    int16_t values[8];
    if (a9clut_ap_native_preview_staged() || a9clut_ap_read_native_preview(values)) return 0;
#endif
    return __atomic_load_n(&ap->active_slot, __ATOMIC_ACQUIRE) == P4L_OFF_SLOT &&
           __atomic_load_n(&ap->active_marker, __ATOMIC_ACQUIRE) == 0u &&
           __atomic_load_n(&ap->req_pending, __ATOMIC_ACQUIRE) == 0u &&
           __atomic_load_n(&ap->worker_state, __ATOMIC_ACQUIRE) != A9CLUT_WST_RUNNING;
}

void a9clut_ui_queue_preview(a9clut_ui_state *ui) {
    uint32_t slot = ui->focused_slot;
    int off = slot >= P4L_SLOTS || !(ui->occupied_mask & (1u << slot));
    ui->preview_count++;
    ui->preview_ticket = ui->preview_failed = 0;
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
    if (off && ap_is_already_off_idle(a9clut_ap_get_state())) return;
    uint32_t serial = ui->preview_count;
    uint32_t ticket = a9clut_worker_submit(A9CLUT_REQ_FROM_SELECTOR | A9CLUT_REQ_PREVIEW,
        off ? P4L_OFF_SLOT : slot, ui->shown_generation, 0, off ? NULL : &ui->edit_settings);
    if (a9clut_ui_cl_is_active() && ui->selector_status == A9CLUT_SEL_READY &&
        ui->preview_count == serial && ui->focused_slot == slot) {
        ui->preview_ticket = ticket;
        ui->preview_failed = !ticket;
    }
#else
    (void)off;
#endif
}

static int ui_needs_saved_selection(const a9clut_ui_state *ui, const a9clut_ap_state *ap) {
    return ui->commit_count || ui->saved_slot != P4L_OFF_SLOT || !ap_is_already_off_idle(ap) ||
           (__atomic_load_n(&ap->initialized, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&ap->cached_committed_slot, __ATOMIC_ACQUIRE) < P4L_SLOTS);
}

static void ui_restore_saved(a9clut_ui_state *ui) {
    a9clut_ap_state *ap = a9clut_ap_get_state();
    /* Simply opening a cold page must not activate its saved look on exit. */
    int untouched_idle = ap_is_already_off_idle(ap) && !ui->commit_count &&
        ui->entry_rpc_seq == __atomic_load_n(&ap->rpc_seq, __ATOMIC_ACQUIRE);
    if (!untouched_idle && ui_needs_saved_selection(ui, ap)) {
        /* The last OK may be pending, rejected or durably written even if
         * an error was reported. Resolve the saved selection on the worker. */
        uint32_t saving = ui->selector_status == A9CLUT_SEL_SAVING ? ui->save_ticket : 0u;
        (void)a9clut_worker_submit(A9CLUT_REQ_REVERT, P4L_OFF_SLOT, saving, 0u, NULL);
    }
    ui->cancel_count++;
}

/* ---------- 1. Creative Look 0xC6 Selector & 0xC7 8+1 Detail Editor ---------- */

static int32_t selector_from_cache(a9clut_ui_state *ui) {
#ifndef A9CLUT_LIBRARY_ONLY
    int32_t rc = a9clut_selector_read_cache(ui);
    if (rc == P4L_OK) {
        if (ui->focused_slot < P4L_SLOTS)
            clamp_ui_settings(&ui->edit_settings, ui->slot_defaults);
        ui->selector_status = A9CLUT_SEL_READY;
    }
    return rc;
#else
    (void)ui;
    return P4L_UNCERTAIN;
#endif
}

static void queue_saved_controls(a9clut_ui_state *ui) {
    uint32_t slot = ui->focused_slot;
    if (slot != P4L_OFF_SLOT && (slot >= P4L_SLOTS || !(ui->occupied_mask & (1u<<slot)))) return;
    ui->preview_ticket = ui->preview_failed = 0;
    ui->selector_status = A9CLUT_SEL_SAVING;
    uint32_t ticket = a9clut_worker_submit(A9CLUT_REQ_FROM_SELECTOR |
        (slot==P4L_OFF_SLOT ? A9CLUT_REQ_OFF : A9CLUT_REQ_COMMIT),
        slot, ui->shown_generation, 0, slot==P4L_OFF_SLOT ? NULL : &ui->edit_settings);
    if (!a9clut_ui_cl_is_active() || ui->selector_status != A9CLUT_SEL_SAVING) return;
    ui->save_ticket=ticket;
    if (ticket) ui->commit_count++;
    if (!ticket) ui->selector_status = A9CLUT_SEL_SAVE_FAILED;
}

/* Only the UI consumes a ticket. A completion cannot open or navigate a page. */
static void poll_selector(a9clut_ui_state *ui) {
    int32_t rc;
    if (ui->preview_ticket && !a9clut_library_poll(ui->preview_ticket, &rc)) {
        ui->preview_ticket = 0;
        ui->preview_failed = a9clut_partial_result(rc) ? (uint32_t)rc : (rc != P4L_OK && rc != P4L_NOOP);
    }
    if (ui->selector_status == A9CLUT_SEL_SAVING) {
        if (ui->save_ticket && !a9clut_library_poll(ui->save_ticket, &rc)) {
            ui->save_ticket = 0;
            ui->preview_failed = a9clut_partial_result(rc) ? (uint32_t)rc : 0u;
            ui->selector_status = (rc == P4L_OK || rc == P4L_NOOP || a9clut_partial_result(rc)) &&
                selector_from_cache(ui) == P4L_OK ?
                A9CLUT_SEL_SAVED : A9CLUT_SEL_SAVE_FAILED;
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
            if (detail_save_pending) {
                detail_save_pending=0;
                if (ui->selector_status==A9CLUT_SEL_SAVED) ui->selector_status=A9CLUT_SEL_READY;
            }
            if (reopened_save) {
                reopened_save=exited_save=0;
                if (ui->selector_status==A9CLUT_SEL_SAVED) {
                    /* Fresh page is editable. Render the previous receipt
                     * until navigation, not as a terminal SAVED page. */
                    ui->selector_status=A9CLUT_SEL_READY;
                    reopened_notice=ui->focused_slot==exited_slot;
                    if (!reopened_notice) ui->preview_failed=0;
                }
            }
#endif
        }
        return;
    }
    if (ui->selector_status == A9CLUT_SEL_LOADING) {
        if (!ui->metadata_ticket ||
            a9clut_library_poll(ui->metadata_ticket, &rc)) return;
        ui->metadata_ticket = 0;
        if (rc != P4L_OK) {
            ui->selector_status = A9CLUT_SEL_FAILED;
            return;
        }
    } else if (ui->selector_status != A9CLUT_SEL_WAIT_WRITE &&
               ui->selector_status != A9CLUT_SEL_REFUSED) {
        return;
    }
    /* A writer or a refused metadata request can leave us without a
     * ticket. Read the published rows without scheduling more work. */
    rc = selector_from_cache(ui);
    if (rc != P4L_OK) {
        if (rc == P4L_BUSY) ui->selector_status = A9CLUT_SEL_WAIT_WRITE;
        else if (ui->selector_status != A9CLUT_SEL_REFUSED) ui->selector_status = A9CLUT_SEL_FAILED;
        return;
    }
    /* The native page may have initialized its option ID from the placeholder
     * getter. Align only a cursor belonging to this list, before the next key. */
    uint32_t *opt = clut_native_c6_opt_id();
    if (opt && *opt >= A9CLUT_OPT_OFF && *opt < A9CLUT_OPT_OFF + A9CLUT_OPT_COUNT)
        *opt = A9CLUT_OPT_OFF + (ui->focused_slot < P4L_SLOTS ? ui->focused_slot + 1u : 0u);
}

static void forget_selector_ticket(a9clut_ui_state *ui) {
    if (ui->metadata_ticket) a9clut_metadata_drop_ticket(ui->metadata_ticket);
    ui->metadata_ticket = 0;
}

int32_t a9clut_ui_open_selector(void) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (ui->mode == A9CLUT_UIM_CL_LIST && (ui->selector_status == A9CLUT_SEL_LOADING ||
        ui->selector_status == A9CLUT_SEL_WAIT_WRITE
        || (ui->selector_status >= A9CLUT_SEL_SAVING && ui->selector_status <= A9CLUT_SEL_SAVE_FAILED)
        )) return P4L_OK;
    memset(ui, 0, sizeof(*ui));
    detail_save_pending=0;
    ui->focused_slot = ui->saved_slot = UINT32_MAX; /* unknown, not Off */
    ui->selector_status = A9CLUT_SEL_LOADING;
    ui->scene = A9CLUT_SCENE_CL_LIST;
    __atomic_store_n(&ui->mode, A9CLUT_UIM_CL_LIST, __ATOMIC_RELEASE);
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
    reopened_notice=0;
    reopened_save=exited_save;
    if (reopened_save) {
        /* The prior OK left while the job might still be queued. Don't
         * issue edits using stale metadata until this exact receipt settles. */
        ui->save_ticket=reopened_save;
        ui->selector_status=A9CLUT_SEL_SAVING;
        poll_selector(ui);
        return P4L_OK;
    }
#endif
    int32_t rc = selector_from_cache(ui);
    if (rc == P4L_BUSY) {
        ui->selector_status = A9CLUT_SEL_WAIT_WRITE;
    } else if (rc != P4L_OK) {
        uint32_t ticket = a9clut_worker_submit(A9CLUT_REQ_METADATA, 0, 0, 0, NULL);
        if (ui->mode == A9CLUT_UIM_CL_LIST && ui->selector_status == A9CLUT_SEL_LOADING) {
            ui->metadata_ticket = ticket;
            if (!ticket) ui->selector_status = A9CLUT_SEL_REFUSED;
        } else if (ticket != ui->metadata_ticket) {
            a9clut_metadata_drop_ticket(ticket); /* left while native registration was returning */
        }
    }
    return P4L_OK;
}

int32_t a9clut_ui_enter_detail(void) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (ui->mode != A9CLUT_UIM_CL_LIST || ui->selector_status != A9CLUT_SEL_READY)
        return P4L_ARGUMENT;
    /* A7M4 parity: RIGHT key on Off or empty slot MUST NOT enter 0xC7 detail editor! */
    if (ui->focused_slot >= P4L_SLOTS ||
        ((ui->occupied_mask >> ui->focused_slot) & 1u) == 0u) {
        ui->blocked_right_cnt++;
        return P4L_ARGUMENT;
    }
    detail_entry_settings=ui->edit_settings;
    ui->detail_cell = 0u;
    ui->scene = A9CLUT_SCENE_CL_DETAIL;
    __atomic_store_n(&ui->mode, A9CLUT_UIM_CL_DETAIL, __ATOMIC_RELEASE);
    return P4L_OK;
}

void a9clut_ui_close_selector(int commit) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (!a9clut_ui_cl_is_active()) return;
    if (ui->selector_status != A9CLUT_SEL_READY) {
        if (commit) return;
        forget_selector_ticket(ui);
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
        if (ui->selector_status == A9CLUT_SEL_SAVING || ui->selector_status == A9CLUT_SEL_SAVE_FAILED)
            ui_restore_saved(ui);
#endif
    } else if (commit) {
        queue_saved_controls(ui);
        return;
    } else {
        ui_restore_saved(ui);
    }
    ui->scene = 0u;
    __atomic_store_n(&ui->mode, A9CLUT_UIM_INACTIVE, __ATOMIC_RELEASE);
}

uint32_t a9clut_ui_detail_hitbox_visible(uint32_t widget_idx) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (widget_idx < A9CLUT_DETAIL_HITBOX_FIRST || widget_idx > A9CLUT_DETAIL_HITBOX_LAST) {
        return 0u;
    }
    return ((widget_idx - A9CLUT_DETAIL_HITBOX_FIRST) != ui->detail_cell) ? 1u : 0u;
}

/* Visible row != option raw value for a sparse library. Off is always row0. */
static uint32_t slot_to_row(uint32_t slot) {
    if(slot>=P4L_SLOTS)return 0;
    uint32_t row=1,mask=g_a9clut_ui.occupied_mask;
    for(uint32_t i=0;i<slot;i++)row+=(mask>>i)&1u;
    return (mask&(1u<<slot))?row:0;
}
static uint32_t row_to_slot(uint32_t row) {
    if(!row)return P4L_OFF_SLOT;
    for(uint32_t i=0;i<P4L_SLOTS;i++)if(g_a9clut_ui.occupied_mask&(1u<<i)) {
        if(!--row)return i;
    }
    return UINT32_MAX;
}
static uint32_t visible_rows(void) {
    uint32_t count=1;
    for(uint32_t i=0;i<P4L_SLOTS;i++)count+=(g_a9clut_ui.occupied_mask>>i)&1u;
    return count;
}
#ifndef A9CLUT_NATIVE_SCALARS
static int controller_portrait(const void *ctrl) {
    /* Native C6/C7 handlers read controller+0x180 (0 landscape, nonzero portrait). */
    return ctrl && *(const uint32_t *)((const uint8_t *)ctrl+0x180)!=0;
}
#endif

static int is_evt_up(uint32_t e)    { return e == A9CLUT_EVT_KEY_UP    || e == A9CLUT_EVT_KEY_UP_REP; }
static int is_evt_down(uint32_t e)  { return e == A9CLUT_EVT_KEY_DOWN  || e == A9CLUT_EVT_KEY_DOWN_REP; }
static int is_evt_left(uint32_t e)  { return e == A9CLUT_EVT_KEY_LEFT  || e == A9CLUT_EVT_KEY_LEFT_REP; }
static int is_evt_right(uint32_t e) { return e == A9CLUT_EVT_KEY_RIGHT || e == A9CLUT_EVT_KEY_RIGHT_REP; }
static int is_evt_dcw(uint32_t e)   { return e == A9CLUT_EVT_DIAL_CW   || e == A9CLUT_EVT_DIAL_CW_2  || e == A9CLUT_EVT_DIAL_CW_3; }
static int is_evt_dccw(uint32_t e)  { return e == A9CLUT_EVT_DIAL_CCW  || e == A9CLUT_EVT_DIAL_CCW_2 || e == A9CLUT_EVT_DIAL_CCW_3; }
static int is_evt_sub_dial(uint32_t e) {
    return e == A9CLUT_EVT_DIAL_SUB_CW   || e == A9CLUT_EVT_DIAL_SUB_CCW ||
           e == A9CLUT_EVT_DIAL_SUB_CW_2 || e == A9CLUT_EVT_DIAL_SUB_CCW_2;
}

/* Show the last received ID, never the ID stamped into the AP. Its first
 * eight hex digits fit this label; the worker compares all sixteen bytes. */
static const char *peer_label(char out[129], int saved, int partial, const char *fallback) {
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
    uint8_t id[16];
    unsigned state=a9clut_ap_cached_cp_id(id);
    if (partial) {
        if (state==A9CP_ID_UNAVAILABLE) return saved ? "Saved. No ID reply" : "Native only. No ID reply";
        if (state==A9CP_ID_NOT_READY) return saved ? "Saved. CP not ready" : "Native only. CP not ready";
        if (state==A9CP_ID_REJECTED) return saved ? "Saved. ID request rejected" : "Native only. ID request rejected";
        if (state==A9CP_ID_EMPTY) return saved ? "Saved. Empty CP ID" : "Native only. Empty CP ID";
    }
    if (state==A9CP_ID_MATCH && partial)
        return saved ? "Saved. CP OK; LUT unconfirmed" : "CP OK; LUT unconfirmed";
    const char *prefix=state==A9CP_ID_OTHER ? (saved ? "Saved. Other CP: " : "Other CP: ") :
        state==A9CP_ID_MATCH && saved ? "Saved. CP OK: " : NULL;
    if (prefix) {
        static const char hex[]="0123456789abcdef";
        unsigned n=0;
        while (*prefix) out[n++]=*prefix++;
        for (unsigned i=0;i<4;i++) {
            out[n++]=hex[id[i]>>4];
            out[n++]=hex[id[i]&15];
        }
        out[n]=0;
        return out;
    }
#else
    (void)out; (void)saved; (void)partial;
#endif
    return fallback;
}

/* 0xC6 (scr7036_0029) LIST selector presenter post-update: shows actual LUT name */
void a9clut_hook_c6_pres_update(void *presenter) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint8_t *view;
    char label[129];

    if (__atomic_load_n(&ui->mode, __ATOMIC_ACQUIRE) != A9CLUT_UIM_CL_LIST) {
        clut_orig_c6_pres_update(presenter);
        return;
    }
    /* A paint can echo the native getter through the setter. Rendering a
     * restored selection must never preview the placeholder or the saved row. */
    int painting = ui->transition == A9CLUT_UI_IDLE;
    if (painting) ui->transition = A9CLUT_UI_PRESENTING;
    poll_selector(ui);
    clut_orig_c6_pres_update(presenter);
    if (painting && ui->transition == A9CLUT_UI_PRESENTING) ui->transition = A9CLUT_UI_IDLE;
    if (ui->mode != A9CLUT_UIM_CL_LIST || !presenter) return;
    view = *(uint8_t **)((uint8_t *)presenter + 0x20);
    if(ui->focused_slot<P4L_SLOTS)ui_summary(view,13u,ui);
    if (ui->selector_status != A9CLUT_SEL_READY) {
        if (ui->selector_status >= A9CLUT_SEL_SAVING && ui->selector_status <= A9CLUT_SEL_SAVE_FAILED) {
            const char *text = ui->selector_status == A9CLUT_SEL_SAVING ? "Saving..." :
                ui->selector_status == A9CLUT_SEL_SAVED ?
                    (ui->preview_failed == 2u ? "Saved. LUT unconfirmed" : "Saved. MENU: back") :
                    "Save unconfirmed. Reopen.";
            if (ui->selector_status==A9CLUT_SEL_SAVED && ui->focused_slot<P4L_SLOTS)
                text=ui->preview_failed==A9CLUT_TABLES_FULL ? "Saved. LUT cache full" :
                     peer_label(label,1,ui->preview_failed==2u,text);
            set_dialog_text(view, 0x108u, text);
            return;
        }
        const char *text = ui->selector_status == A9CLUT_SEL_WAIT_WRITE ? "Storage busy. MENU: back" :
            ui->selector_status == A9CLUT_SEL_LOADING ? "Loading looks..." : "Cannot load looks";
        set_dialog_text(view, 0x108u, text);
        return;
    }
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
    if (reopened_notice && !ui->preview_count) {
        const char *last=ui->preview_failed==A9CLUT_TABLES_FULL ? "Saved. LUT cache full" :
            ui->focused_slot==P4L_OFF_SLOT && !ui->preview_failed ? "Saved. Off" :
            peer_label(label,1,ui->preview_failed==A9CLUT_NATIVE_ONLY,"Selection saved");
        set_dialog_text(view,0x108u,last); return;
    }
#endif
    if (ui->preview_failed) {
        set_dialog_text(view, 0x108u, ui->preview_failed == A9CLUT_TABLES_FULL ?
            "LUT cache full. Native only" : ui->preview_failed == 2u ?
            peer_label(label,0,1,"Native only. LUT unconfirmed") : "Preview unavailable");
        return;
    }
    if (ui->focused_slot == P4L_OFF_SLOT) {
        set_dialog_text(view, 0x108u, "Off");
        return;
    }
    if (!view || ui->focused_slot >= P4L_SLOTS || !(ui->occupied_mask & (1u << ui->focused_slot))) return;
    fmt_slot_label(label, ui->focused_slot, ui->focused_name);
    set_dialog_text(view, 0x108u, label); /* [11] No2_Settingvaluename */
}

/* 0xC6 (scr7036_0029) LIST selector controller vtable[2] dispatch */
int32_t a9clut_hook_c6_dispatch(void *ctrl, const void *msg, uint32_t event) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (__atomic_load_n(&ui->mode, __ATOMIC_ACQUIRE) != A9CLUT_UIM_CL_LIST) {
        return clut_orig_c6_dispatch(ctrl, msg, event);
    }
    if (ui->transition) return 1;
#ifdef A9CLUT_NATIVE_SCALARS
    const int portrait=0; /* separately shipped legacy editor */
#else
    const int portrait=controller_portrait(ctrl);
#endif
    if (ui->selector_status != A9CLUT_SEL_READY) {
        if (event == A9CLUT_EVT_KEY_MENU || (!portrait && is_evt_left(event))) {
            ui->transition = A9CLUT_UI_CLOSING;
            a9clut_ui_close_selector(0);
            (void)clut_orig_c6_dispatch(ctrl, msg, A9CLUT_EVT_KEY_MENU);
            ui->transition = A9CLUT_UI_IDLE;
        } else {
            /* Ignore edits made before readiness. Keep native lifecycle and
             * unrelated events deliverable during storage reads and writes. */
            int edit = is_evt_up(event) || is_evt_down(event) || is_evt_right(event) || is_evt_left(event) ||
                is_evt_dcw(event) || is_evt_dccw(event) || is_evt_sub_dial(event) ||
                event == A9CLUT_EVT_KEY_OK || event == A9CLUT_EVT_TOUCH_LIST_SEL ||
                event == A9CLUT_EVT_TOUCH_WIDGET || event == A9CLUT_EVT_TOUCH_WIDGET_2;
            if (!edit) {
                ui->transition = A9CLUT_UI_PRESENTING;
                int32_t rc = clut_orig_c6_dispatch(ctrl, msg, event);
                ui->transition = A9CLUT_UI_IDLE;
                return rc;
            }
            poll_selector(ui);
        }
        return 1;
    }

    /* 1. Verified A7M4/A9M3 type-4 vertical list touch selection (0x020F0001 on 0xC6) */
    if (event == A9CLUT_EVT_TOUCH_LIST_SEL) {
        const uint32_t *m = (const uint32_t *)msg;
        uint32_t prev_slot, slot;
        if (!m) return 0;
        if (m[0] != 4u || m[2] != event || m[3] != 0u ||
            m[4] != A9CLUT_LIST_WIDGET_VLIST ||
            m[5] != A9CLUT_SCENE_CL_LIST || m[6] >= visible_rows()) {
            return 0;
        }
        prev_slot = ui->focused_slot;
        uint32_t touch_row = m[6];  /* the native handler may consume the message */
        ui->native_row = A9CLUT_OPT_COUNT;
        ui->transition = A9CLUT_UI_NAVIGATING;
        (void)clut_orig_c6_dispatch(ctrl, msg, event);
        ui->transition = A9CLUT_UI_IDLE;
        if (ui->mode != A9CLUT_UIM_CL_LIST) return 1;
        /* The validated list event names the touched row. A model setter
         * inside native dispatch may only be echoing the saved option. */
        slot = row_to_slot(touch_row);
        uint32_t *selected=clut_native_c6_opt_id();
        if(selected)*selected=A9CLUT_OPT_OFF+(slot<P4L_SLOTS?slot+1u:0u);
        if (slot != prev_slot) {
            ui->focused_slot = slot;
            ui_load_slot_settings(ui, slot);
            a9clut_ui_queue_preview(ui);
        }
        return 1;
    }

    /* C6 repeat only asks the native event manager to redeliver UP/DOWN.
     * It can return success even when there is no manager. Let the actual
     * navigation event own the row and preview, if it arrives. */
    if (event == A9CLUT_EVT_KEY_UP_REP || event == A9CLUT_EVT_KEY_DOWN_REP ||
        (portrait && (event==A9CLUT_EVT_KEY_LEFT_REP || event==A9CLUT_EVT_KEY_RIGHT_REP)))
        return clut_orig_c6_dispatch(ctrl, msg, event);
    int up = (portrait?is_evt_left(event):is_evt_up(event)) || is_evt_dccw(event);
    if (up || (portrait?is_evt_right(event):is_evt_down(event)) || is_evt_dcw(event)) {
        uint32_t *opt = clut_native_c6_opt_id();
        uint32_t before = opt ? *opt : 0u;
        uint32_t row = slot_to_row(ui->focused_slot);
        ui->native_row = A9CLUT_OPT_COUNT;
        ui->transition = A9CLUT_UI_NAVIGATING;
        (void)clut_orig_c6_dispatch(ctrl, msg, event);
        ui->transition = A9CLUT_UI_IDLE;
        if (ui->mode != A9CLUT_UIM_CL_LIST) return 1;
        uint32_t after = opt ? *opt : 0u;
        /* Trust a real native option only if it remains visible. Otherwise
         * advance within the compact visible-row map (never through holes). */
        uint32_t raw=after>=A9CLUT_OPT_OFF && after<A9CLUT_OPT_OFF+A9CLUT_OPT_COUNT ? after-A9CLUT_OPT_OFF : UINT32_MAX;
        if(after!=before && (raw==0 || (raw<=P4L_SLOTS && (ui->occupied_mask&(1u<<(raw-1u))))))
            row=slot_to_row(raw?raw-1u:P4L_OFF_SLOT);
        else row=up?(row?row-1u:visible_rows()-1u):(row+1u)%visible_rows();
        uint32_t selected=row_to_slot(row);
        if(opt)*opt=A9CLUT_OPT_OFF+(selected<P4L_SLOTS?selected+1u:0u);
        if (row_to_slot(row) != ui->focused_slot) {
            ui->focused_slot = row_to_slot(row);
            ui_load_slot_settings(ui, ui->focused_slot);
            a9clut_ui_queue_preview(ui);
        }
        return 1;
    }
    if ((portrait?(is_evt_up(event)||is_evt_down(event)):is_evt_right(event)) || is_evt_sub_dial(event)) {
        if (!ctrl || ui->focused_slot >= P4L_SLOTS || !(ui->occupied_mask & (1u << ui->focused_slot))) {
            ui->blocked_right_cnt++;
            return 1;
        }
        /* RIGHT_REP is normally reprocessed as RIGHT by the framework.
         * A secondary dial has no verified C7-open contract on this page. */
        if (event == A9CLUT_EVT_KEY_RIGHT_REP || event == A9CLUT_EVT_KEY_UP_REP || event == A9CLUT_EVT_KEY_DOWN_REP)
            return clut_orig_c6_dispatch(ctrl,msg,event);
        if (event != (portrait?A9CLUT_EVT_KEY_UP:A9CLUT_EVT_KEY_RIGHT) &&
            !(portrait && event==A9CLUT_EVT_KEY_DOWN))return 1;
#ifdef A9CLUT_NATIVE_SCALARS
        if(*(uint32_t *)((uint8_t *)ctrl+0x180)!=0u)return 1;
#endif
        void *router = *(void **)((uint8_t *)ctrl + 0x170);
        if (!router || !*(uintptr_t **)router || !(*(uintptr_t **)router)[0]) return 1;
        if (a9clut_ui_enter_detail() == P4L_OK) (void)clut_orig_c6_dispatch(ctrl, msg, event);
        return 1;
    }
    if (event == A9CLUT_EVT_KEY_OK || event == A9CLUT_EVT_KEY_MENU || (!portrait && is_evt_left(event))) {
        int commit = event == A9CLUT_EVT_KEY_OK;
        ui->transition = A9CLUT_UI_CLOSING;
        a9clut_ui_close_selector(commit);
        if (commit) {
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
            /* Native C6 0x2267F6C: return via router slot 4 on the live
             * key controller. Never replay stock OK or pop from paint. */
            if (ctrl && ui->mode==A9CLUT_UIM_CL_LIST && ui->transition==A9CLUT_UI_CLOSING &&
                ui->selector_status==A9CLUT_SEL_SAVING && ui->save_ticket) {
                void *router=*(void **)((uint8_t *)ctrl+0x170);
                if (router && *(uintptr_t **)router && (*(uintptr_t **)router)[4] &&
                    a9clut_arm_save_exit(ui->save_ticket)) {
                    exited_save=ui->save_ticket;
                    exited_slot=ui->focused_slot;
                    ui->scene=0;
                    ui->transition=A9CLUT_UI_IDLE;
                    __atomic_store_n(&ui->mode,A9CLUT_UIM_INACTIVE,__ATOMIC_RELEASE);
                    ui_route_back(ctrl); /* may synchronously re-enter UI */
                    return 1; /* no stale state writes after navigation */
                }
            }
#endif
            ui->transition=A9CLUT_UI_IDLE; return 1;
        }
        (void)clut_orig_c6_dispatch(ctrl, msg, commit ? event : A9CLUT_EVT_KEY_MENU);
        ui->transition = A9CLUT_UI_IDLE;
        return 1;
    }
    return clut_orig_c6_dispatch(ctrl, msg, event);
}

/* A9M3 view entries are 24-byte {type, object, parameter} triples, not
 * A7M4 No80..88 hitboxes. Fixed indices below are from 556F580/226D988. */
static uint8_t *ui_param(uint8_t *view, unsigned index) {
    return view ? *(uint8_t **)(view+24u*index+16u) : 0;
}
#ifndef A9CLUT_NATIVE_SCALARS
static void ui_visible(uint8_t *view,unsigned index,int visible) {
    uint8_t *p=ui_param(view,index);if(p)p[0x2c]=(uint8_t)visible;
}
#endif
static void ui_summary(uint8_t *view,unsigned index,const a9clut_ui_state *ui) {
    uint8_t *p=ui_param(view,index);if(!p)return;
    int16_t eff[8];a9clut_compute_effective_adj(ui->slot_defaults,ui->edit_settings.delta,eff);
    for(unsigned i=0;i<8;i++) {
        *(uint32_t *)(p+0x34+12*i)=i;
        *(int32_t *)(p+0x38+12*i)=eff[i];p[0x3c+12*i]=0;
    }
    *(uint32_t *)(p+0x94)=0; /* keep all eight native values */
}
static void ui_detail_repaint(void *ctrl) {
#ifdef A9CLUT_NATIVE_SCALARS
    (void)ctrl;return; /* legacy AP-only editor has no live presenter binding */
#endif
    uintptr_t base=a9clut_get_aslr_base();
    uintptr_t delta=(uintptr_t)ctrl-(base+0x07358dc8u);
    /* 1F34D04 initializes FIVE contiguous presenter pointers; 1E2D0C4
     * uses LDR [base,Wslot,SXTW#3]. The controller pool starts immediately
     * after them. Slot5 is NOT a presenter and would alias ctrl0's vtable. */
    if(!ctrl || delta>=5u*0x5000u || delta%0x5000u)return;
    void *p=((void **)(base+0x07358da0u))[delta/0x5000u];if(!p)return;
    a9clut_ui_state *ui=&g_a9clut_ui;
    if(ui->transition)return;
    ui->transition=A9CLUT_UI_PRESENTING;
    a9clut_hook_c7_pres_update(p);
    void *view=*(void **)((uint8_t *)p+0x18);
    uintptr_t *vt=view?*(uintptr_t **)view:0;
    if(vt && vt[4])((void (*)(void *,uint32_t))vt[4])(view,1u);
    if(ui->transition==A9CLUT_UI_PRESENTING)ui->transition=A9CLUT_UI_IDLE;
}

extern uint32_t clut_native_option_raw(uint32_t);
uint32_t a9clut_c7_option_raw(uint32_t option) {
    /* Three presenter-only calls index fixed stock arrays. LUT row16 must
     * never be interpreted as native Off (-1 index); render ST underneath. */
    if(g_a9clut_ui.mode==A9CLUT_UIM_CL_DETAIL && option>=A9CLUT_OPT_OFF &&
       option<A9CLUT_OPT_OFF+A9CLUT_OPT_COUNT)return 0;
    return clut_native_option_raw(option);
}

/* Strength-only ruler decoration. The stock gauge owns three image children:
 * ruler +536, current marker +1400, default marker +2264 (1944EFC/1944FB8).
 * Keep its 0..9 math and tick bitmap, crop off the numeric legend, and attach
 * two genuine view_string children. Never change the global four-mode table.
 * Five live display layers; children are detached/destroyed with their gauge. */
extern void *clut_malloc(size_t);
extern void clut_free(void *);
extern void clut_native_image_render(void *);
extern void clut_native_gauge_destroy(void *);
extern void clut_native_string_construct(void *);
extern void clut_native_string_init(void *);
extern void clut_native_string_render(void *);
extern void clut_native_string_destroy(void *);
extern void clut_native_string_param(void *,const void *);
extern void clut_native_widget_parent(void *,void *);
typedef struct {
    uint8_t *gauge, *labels, *view;
    int32_t geometry[107][4];
    uint32_t box_style[9], strength_color;
    uint8_t active;
} strength_ruler;
static strength_ruler strength_rulers[5];
static strength_ruler *strength_ruler_for(uint8_t *gauge,int create) {
    strength_ruler *empty=0;
    for(unsigned i=0;i<5;i++) {
        if(strength_rulers[i].gauge==gauge)return &strength_rulers[i];
        if(!strength_rulers[i].gauge && !empty)empty=&strength_rulers[i];
    }
    if(create && empty)empty->gauge=gauge;
    return create?empty:0;
}
void a9clut_strength_gauge_destroy(void *object) {
    strength_ruler *r=strength_ruler_for(object,0);
    if(r) {
        if(r->labels) {
            for(unsigned i=0;i<2;i++) {
                void *label=r->labels+0xa50u*i;
                /* Widget::~Widget unlinks its child, as in 1944EA0's
                 * native image children. setParent takes a reference, never NULL. */
                clut_native_string_destroy(label);
            }
            clut_free(r->labels);
        }
        memset(r,0,sizeof(*r));
    }
    clut_native_gauge_destroy(object);
}
void a9clut_strength_ruler_render(void *image) {
    uint8_t *gauge=(uint8_t *)image-536;
    strength_ruler *r=strength_ruler_for(gauge,0);
    int active=r && r->active && g_a9clut_ui.mode==A9CLUT_UIM_CL_DETAIL;
    if(active && !r->labels) {
        r->labels=clut_malloc(2u*0xa50u); /* view_string ends at +0xa48 */
        if(r->labels)for(unsigned i=0;i<2;i++) {
            uint8_t *label=r->labels+0xa50u*i;
            memset(label,0,0xa50u);clut_native_string_construct(label);
            clut_native_widget_parent(label,gauge);
            clut_native_string_init(label);
        }
    }
    if(active && r->labels) {
        uint8_t *p=(uint8_t *)image+472;
        int portrait=gauge[3132]!=0;
        /* Native image_render uses source offset at +34/+36 and crops to
         * +20/+24 without scaling (194C98C). Preserve only the tick column;
         * +30/+32 are the sprite's local position, NOT source coordinates. */
        if(!portrait) {
            *(int32_t *)(p+0x18)=24;*(int32_t *)(p+0x20)=24;
            *(uint16_t *)(p+0x34)=24;
        } else {
            *(int32_t *)(p+0x1c)=20;*(int32_t *)(p+0x24)=24;
            *(uint16_t *)(p+0x36)=20;
        }
    }
    clut_native_image_render(image);
    if(r && r->labels)for(unsigned i=0;i<2;i++) {
        uint8_t *label=r->labels+0xa50u*i,*p=label+472;
        /* Construct common/string parameters using the stock helper, as
         * native compound widgets do (1932BB4). Literal pointers are static. */
        uint64_t common[6]={0};
        memcpy(common,gauge+472,24);
        int portrait=gauge[3132]!=0;
        ((int32_t *)common)[6]=portrait?(i?0:144):-64;
        ((int32_t *)common)[7]=portrait?-30:(i?140:-4);
        ((int32_t *)common)[8]=68;((int32_t *)common)[9]=32;
        ((uint8_t *)common)[44]=(uint8_t)(active && gauge[516]);
        clut_native_string_param(p,common);
        *(const char **)(p+0x38)=i?"10%":"100%";
        *(uint32_t *)(p+0x44)=0x0207a02du;
        *(uint32_t *)(p+0x48)=0x0207a000u;
        *(uint32_t *)(p+0x4c)=0x02066027u;
        *(uint32_t *)(p+0x50)=1u;
        clut_native_string_render(label);
    }
}

/* 0xC7 (scr7036_0030) 8+1 DETAIL editor presenter post-update */
#ifdef A9CLUT_NATIVE_SCALARS
void a9clut_hook_c7_pres_update(void *presenter) {
    static const char *const param_names[9] = {
        "Contrast", "Highlights", "Shadows", "Fade",
        "Saturation", "Sharpness", "Sharp. Range", "Clarity",
#ifdef A9CLUT_NATIVE_SCALARS
        "Adjustment strength"
#else
        "Effect Strength"
#endif
    };
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint8_t *view;
    char val_buf[16];
    uint32_t cell;

    clut_orig_c7_pres_update(presenter);
    if (__atomic_load_n(&ui->mode, __ATOMIC_ACQUIRE) != A9CLUT_UIM_CL_DETAIL || !presenter) {
        return;
    }
    view = *(uint8_t **)((uint8_t *)presenter + 0x20);
    if (!view) return;
    cell = (ui->detail_cell < A9CLUT_DETAIL_CELL_COUNT) ? ui->detail_cell : 0u;
    if (cell == A9CLUT_DETAIL_CELL_STRENGTH) {
        fmt_strength_pct(val_buf, ui->edit_settings.strength);
    } else {
        int16_t eff[8];
        a9clut_compute_effective_adj(ui->slot_defaults, ui->edit_settings.delta, eff);
        fmt_signed_int(val_buf, eff[cell]);
    }
    /* The option name at +0xf0 participates in a native property lookup.
     * Put both the parameter and its value in the parameter-name field. */
    char label[64]; unsigned at=0, j=0;
    const char *name=param_names[cell];
    while (at < sizeof(label)-3 && name[at]) { label[at]=name[at]; ++at; }
    label[at++]=':'; label[at++]=' ';
    while (val_buf[j] && at < sizeof(label)-1) label[at++]=val_buf[j++];
    label[at]=0;
    set_dialog_text(view, 0x108u, label);

}
#else
void a9clut_hook_c7_pres_update(void *presenter) {
    static const uint32_t param_names[9] = {
        0x0200a021u,0x0200a306u,0x0200a30cu,0x0200a303u,
        0x0200a022u,0x0200a023u,0x0200a305u,0x0200a301u,A9CLUT_TXT_STRENGTH
    };
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint8_t *view;
    uint32_t cell;

    view=presenter?*(uint8_t **)((uint8_t *)presenter+0x20):0;
    uint8_t *gauge=view?*(uint8_t **)(view+24u*13u+8u):0;
    strength_ruler *r=gauge?strength_ruler_for(gauge,ui->mode==A9CLUT_UIM_CL_DETAIL):0;
    if (__atomic_load_n(&ui->mode, __ATOMIC_ACQUIRE) != A9CLUT_UIM_CL_DETAIL || !presenter) {
        if(r && r->view==view) {
            for(unsigned i=0;i<107;i++){uint8_t *p=ui_param(view,i);if(p)memcpy(p+0x18,r->geometry[i],16);}
            uint8_t *text=ui_param(view,10);if(text){*(uint32_t *)(text+0x33c)=0;*(void **)(text+0x38)=0;*(uint32_t *)(text+0x48)=r->strength_color;}
            static const uint8_t boxes[9]={22,21,20,19,18,25,24,23,15};
            for(unsigned i=0;i<9;i++){uint8_t *p=ui_param(view,boxes[i]);if(p)*(uint32_t *)(p+0x34)=r->box_style[i];}
            r->active=0;r->view=0;
        }
        clut_orig_c7_pres_update(presenter);return;
    }
    if(r && !r->view) {
        r->view=view;
        for(unsigned i=0;i<107;i++){uint8_t *p=ui_param(view,i);if(p)memcpy(r->geometry[i],p+0x18,16);}
        uint8_t *text=ui_param(view,10);if(text)r->strength_color=*(uint32_t *)(text+0x48);
        static const uint8_t boxes[9]={22,21,20,19,18,25,24,23,15};
        for(unsigned i=0;i<9;i++){uint8_t *p=ui_param(view,boxes[i]);if(p)r->box_style[i]=*(uint32_t *)(p+0x34);}
    }
    clut_orig_c7_pres_update(presenter);
    view = *(uint8_t **)((uint8_t *)presenter + 0x20);
    if (!view) return;
    cell = (ui->detail_cell < A9CLUT_DETAIL_CELL_COUNT) ? ui->detail_cell : 0u;
    if(r)r->active=(uint8_t)(cell==8);
    /* Native localized parameter names; values live in the native strip. */
    uint8_t *name=ui_param(view,11u);
    if(name)*(uint32_t *)(name+0x30)=param_names[cell];
    ui_summary(view,33u,ui);
    /* Horizontal layout: move the eight native cells left into the old
     * style gap; place strength at the far right. Vertical stock layout
     * already puts the style box below the eight parameters. */
    int portrait=(*(uint32_t *)((uint8_t *)presenter+8)-1u)<=1u;
    static const uint8_t boxes[9]={22,21,20,19,18,25,24,23,15};
    if(!portrait) {
        static const int16_t xs[9]={14,84,154,224,294,364,426,488,550};
        static const int16_t widths[9]={70,70,70,70,70,62,62,62,78};
        for(unsigned i=0;i<9;i++) {uint8_t *p=ui_param(view,boxes[i]);if(p){
            *(int32_t *)(p+0x18)=xs[i];*(int32_t *)(p+0x1c)=349;
            *(int32_t *)(p+0x20)=widths[i];*(int32_t *)(p+0x24)=56;}}
        uint8_t *summary=ui_param(view,33u);if(summary){
            *(int32_t *)(summary+0x18)=20;*(int32_t *)(summary+0x1c)=361;
            *(int32_t *)(summary+0x20)=522;*(int32_t *)(summary+0x24)=32;
        }
    } else {
        /* Native portrait item rows: 0,58,115,...400 inside widget33.
         * Never apply landscape column offsets to the rotated widget. */
        uint8_t *summary=ui_param(view,33u);if(summary){
            *(int32_t *)(summary+0x18)=363;*(int32_t *)(summary+0x1c)=25;
            *(int32_t *)(summary+0x20)=84;*(int32_t *)(summary+0x24)=457;
        }
    }
    /* The old white outline is ONE shared image (8/9), not the drag
     * rectangles. Moving only hit/highlight boxes left left that image behind.
     * Give each box its native outlined style and hide the obsolete strip. */
    ui_visible(view,8u,0);ui_visible(view,9u,0);
    for(unsigned i=0;i<9;i++){uint8_t *p=ui_param(view,boxes[i]);if(p)*(uint32_t *)(p+0x34)=1u;}
    /* Repurpose the stock style box as strength without extending Sony's
     * eight-element compound widget. */
    char strength[16];fmt_strength_pct(strength,ui->edit_settings.strength);
    set_dialog_text(view,0xf0u,strength);
    uint8_t *strength_text=ui_param(view,10u),*strength_box=ui_param(view,15u);
    if(strength_text && strength_box) {
        /* Native geometry is x/y/w/h at +18/+1c/+20/+24, verified in
         * 1944A9C and 19873B8; +28 is NOT height. */
        memcpy(strength_text+0x18,strength_box+0x18,16);
        strength_text[0x2c]=1;
        /* view_string +48 is foreground color ID (19873B8). Native
         * eight-item values use 0207A000 white; style-name used A001 orange. */
        *(uint32_t *)(strength_text+0x48)=0x0207a000u;
    }
    ui_visible(view,40u,0); /* old ST style icon */
    for(unsigned i=0;i<9;i++) {
        uint8_t *p=ui_param(view,boxes[i]);if(p){p[0x2c]=1;p[0x30]=(uint8_t)(i==cell);}
    }
    /* Hide native arrows belonging to other cells, then show this pair. */
    for(unsigned i=41;i<107;i++)ui_visible(view,i,0);
    int16_t eff[8];a9clut_compute_effective_adj(ui->slot_defaults,ui->edit_settings.delta,eff);
    static const int8_t minimum[8]={-9,-9,-9,0,-9,0,1,0};
    static const int8_t maximum[8]={9,9,9,9,9,9,5,9};
    int value=cell<8?eff[cell]:(int)ui->edit_settings.strength/10;
    int lo=cell<8?minimum[cell]:1,hi=cell<8?maximum[cell]:10;
    static const uint8_t up[9]={56,54,52,50,48,46,44,42,58};
    static const uint8_t down[9]={55,53,51,49,47,45,43,41,57};
    /* 3AD3EA0 columns2/3 are increase/decrease in portrait. The old
     * reversed parameter pairs showed the wrong arrow at a bound. Strength
     * uses the style box's right/left arrows75/76 in that geometric order. */
    unsigned up_idx=portrait?(cell==8?75u:91u-2u*cell):up[cell];
    unsigned down_idx=portrait?(cell==8?76u:92u-2u*cell):down[cell];
    ui_visible(view,up_idx,value<hi);ui_visible(view,down_idx,value>lo);
    if(!portrait)for(unsigned j=0;j<2;j++) {
        uint8_t *arrow=ui_param(view,j?down_idx:up_idx),*box=ui_param(view,boxes[cell]);
        if(arrow && box)*(int32_t *)(arrow+0x18)=*(int32_t *)(box+0x18)+(*(int32_t *)(box+0x20)-34)/2;
    }
    for(unsigned i=36;i<=39;i++)ui_visible(view,i,1);
    uint8_t *plus=ui_param(view,38u),*minus=ui_param(view,36u);
    if(plus)*(uint32_t *)(plus+0x34)=portrait?0x02010009u:0x02010000u;
    if(minus)*(uint32_t *)(minus+0x34)=portrait?0x02010006u:0x02010003u;
    uint8_t *g=ui_param(view,13u);
    if(g){g[0x2c]=1;*(uint32_t *)(g+0x30)=cell==6?3u:(lo<0?0u:2u);
        *(int32_t *)(g+0x34)=cell==8?value-1:value;
        *(int32_t *)(g+0x38)=cell==8?9:ui->slot_defaults[cell];}
}
#endif

static void adjust_detail_cell(a9clut_ui_state *ui, int32_t dir) {
    uint32_t c = ui->detail_cell;
    if (c < 8u) {
        int16_t before = ui->edit_settings.delta[c];
        int32_t v = (int32_t)before + dir;
        if (v < -32) v = -32;
        if (v > 32)  v = 32;
        ui->edit_settings.delta[c] = (int16_t)v;
        clamp_ui_settings(&ui->edit_settings, ui->slot_defaults);
        if (ui->edit_settings.delta[c] == before) return;
    } else if (c == A9CLUT_DETAIL_CELL_STRENGTH) {
        int32_t s = (int32_t)ui->edit_settings.strength + dir * 10;
        if (s < 10)  s = 10;
        if (s > 100) s = 100;
        if (ui->edit_settings.strength == (uint16_t)s) return;
        ui->edit_settings.strength = (uint16_t)s;
    } else return;
    a9clut_ui_queue_preview(ui);
}

/* 0xC7 (scr7036_0030) 8+1 DETAIL editor controller vtable[2] dispatch */
int32_t a9clut_hook_c7_dispatch(void *ctrl, const void *msg, uint32_t event) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (__atomic_load_n(&ui->mode, __ATOMIC_ACQUIRE) != A9CLUT_UIM_CL_DETAIL) {
        return clut_orig_c7_dispatch(ctrl, msg, event);
    }
    if (ui->transition) return 1;

    if ((event == 0x03010000u || event == A9CLUT_EVT_TOUCH_WIDGET || event == A9CLUT_EVT_TOUCH_WIDGET_2) && msg) {
        const uint32_t *m = (const uint32_t *)msg;
        uint32_t widx = (m[4] >= A9CLUT_DETAIL_HITBOX_FIRST && m[4] <= A9CLUT_DETAIL_HITBOX_LAST)
                            ? m[4] : m[3];
        /* Native touch payload uses the view-entry index, not its NoXX
         * display name (556F580 + 72*i, uint16 at +58). */
        static const uint8_t hit[9]={22,21,20,19,18,25,24,23,15};
        uint32_t native_idx=m[3];
        for(unsigned i=0;i<9;i++)if(native_idx==hit[i]) {
            ui->detail_cell=i;ui_detail_repaint(ctrl);return 1;
        }
        if(native_idx==38u || native_idx==36u) {
            /* Native +/- buttons emit the configured UP/DOWN event. Their
             * pointer press/release notifications must not double-step it. */
            return 1;
        }
        if (native_idx==16u || widx == A9CLUT_DETAIL_WIDGET_BACK || widx == 3u || m[4] == 3u) {
            ui->edit_settings=detail_entry_settings;
            a9clut_ui_queue_preview(ui);ui->cancel_count++;
            ui->scene = A9CLUT_SCENE_CL_LIST;
            __atomic_store_n(&ui->mode, A9CLUT_UIM_CL_LIST, __ATOMIC_RELEASE);
            ui_route_back(ctrl);
            return 1;
        }
    }

    /* Native C7 0x02030000 routes to reset confirmation (226A228). Our
     * isolated controls reset directly without mutating stock style models. */
    if(event==0x02030000u) {
        memset(ui->edit_settings.delta,0,sizeof(ui->edit_settings.delta));
        ui->edit_settings.strength=100;
        a9clut_ui_queue_preview(ui);ui_detail_repaint(ctrl);return 1;
    }
    /* Keep the separately shipped native-controls editor's key layout.
     * The full-look editor follows the A7M4 horizontal parameter strip. */
#ifdef A9CLUT_NATIVE_SCALARS
    const int previous = is_evt_up(event), next = is_evt_down(event);
    const int decrease = is_evt_left(event), increase = is_evt_right(event);
#else
    const int portrait=controller_portrait(ctrl);
    const int previous = portrait?is_evt_up(event):is_evt_left(event);
    const int next = portrait?is_evt_down(event):is_evt_right(event);
    const int decrease = portrait?is_evt_left(event):is_evt_down(event);
    const int increase = portrait?is_evt_right(event):is_evt_up(event);
#endif
    if (previous) {
        ui->detail_cell = (ui->detail_cell == 0u) ? (A9CLUT_DETAIL_CELL_COUNT - 1u)
                                                  : (ui->detail_cell - 1u);
        ui_detail_repaint(ctrl);
        return 1;
    }
    if (next) {
        ui->detail_cell = (ui->detail_cell + 1u) % A9CLUT_DETAIL_CELL_COUNT;
        ui_detail_repaint(ctrl);
        return 1;
    }
    if (decrease || is_evt_dccw(event)) {
        adjust_detail_cell(ui, -1);
        ui_detail_repaint(ctrl);
        return 1;
    }
    if (increase || is_evt_dcw(event)) {
        adjust_detail_cell(ui, +1);
        ui_detail_repaint(ctrl);
        return 1;
    }
    if (event == A9CLUT_EVT_KEY_OK) {
        detail_save_pending=1;
        queue_saved_controls(ui);
        ui->scene = A9CLUT_SCENE_CL_LIST;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_CL_LIST, __ATOMIC_RELEASE);
        ui_route_back(ctrl);
        return 1;
    }
    if (event == A9CLUT_EVT_KEY_MENU) {
        ui->edit_settings=detail_entry_settings;
        a9clut_ui_queue_preview(ui);
        ui->cancel_count++;
        ui->scene = A9CLUT_SCENE_CL_LIST;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_CL_LIST, __ATOMIC_RELEASE);
        ui_route_back(ctrl);
        return 1;
    }
    return clut_orig_c7_dispatch(ctrl, msg, event);
}

/* ---------- 2. Shared scr7246 Header Swap & Coordinator (Chained before a9csnd) ---------- */

static uint32_t wait_ticket, wait_epoch, registering_wait, library_message;
static uint32_t slot_ticket, replace_chosen;
static int32_t slot_result;

/* A plain p4_library_snapshot also returns the old index when ready == 0.
 * Take the same try-lock as a P4 operation so readiness and the rows agree.
 * Never initialize the backend, wait for the writer, or synthesize an empty mask. */
static int32_t read_slot_rows(a9clut_ui_state *ui, int with_names) {
    a9clut_ap_state *ap = a9clut_ap_get_state();
    if (!__atomic_load_n(&ap->initialized, __ATOMIC_ACQUIRE)) return P4L_UNCERTAIN;
    p4l_context *ctx = ap->lib_ctx;
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&ctx->busy, &expected, 1u, 0,
                                     __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return P4L_BUSY;
    int32_t rc = ctx->ready ? P4L_OK : P4L_UNCERTAIN;
    if (rc == P4L_OK) {
        ui->occupied_mask = ctx->current.mask;
        if (with_names) g_ui_snap_buf = ctx->current;
    }
    __atomic_store_n(&ctx->busy, 0u, __ATOMIC_RELEASE);
    return rc;
}

static int32_t manager_rows(a9clut_ui_state *ui, int with_names) {
    if (slot_ticket) {
        if (a9clut_library_poll(slot_ticket, &slot_result)) return P4L_BUSY;
        slot_ticket = 0;
    }
    /* A refused submission has no ticket to poll. Another worker may have
     * made the snapshot ready in the meantime. */
    if (slot_result == P4L_OK || slot_result == P4L_BUSY) return read_slot_rows(ui, with_names);
    return slot_result;
}

static int request_slot_rows(a9clut_ui_state *ui) {
    slot_result = P4L_BUSY;
    uint32_t ticket = a9clut_worker_submit(A9CLUT_REQ_METADATA, 0, 0, 0, NULL);
    if (ui->mode != A9CLUT_UIM_SCR_SLOTS) {
        a9clut_metadata_drop_ticket(ticket);
        return 0;
    }
    slot_ticket = ticket;
    return 1;
}
/* Registration can call back into the UI before returning a ticket. Never
 * navigate or publish that ticket on behalf of a page which has since left. */
static void open_library_wait(void *controller, uint32_t mode, uint32_t scene,
                              uint32_t kind, uint32_t slot, uint32_t arg, uint32_t card) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint32_t epoch = ++wait_epoch;
    wait_ticket = 0;
    registering_wait = 1;
    ui->scene = scene;
    __atomic_store_n(&ui->mode, mode, __ATOMIC_RELEASE);
    uint32_t ticket = a9clut_worker_submit(kind, slot, arg, card, NULL);
    if (wait_epoch != epoch || ui->mode != mode || ui->scene != scene) {
        a9clut_storage_drop_ticket(ticket);
        return;
    }
    wait_ticket = ticket;  /* zero is a refused submission; let the page report it */
    registering_wait = 0;
    ui_route_scene(controller, scene);
}

static void leave_library_wait(void) {
    ++wait_epoch;
    registering_wait = 0;
    if (wait_ticket) a9clut_storage_drop_ticket(wait_ticket);
    wait_ticket = 0;
}
static uint32_t library_error(int32_t rc) {
    if (rc == P4L_UNCERTAIN) return A9CLUT_TXT_UNCERTAIN;
    if (rc == P4L_CANCELED) return A9CLUT_TXT_CANCELED;
    if (rc == P4L_BUSY) return A9CLUT_TXT_ERR_BUSY;
    if (rc == P4L_FORMAT) return A9CLUT_TXT_ERR_FORMAT;
    return rc < 0 ? A9CLUT_TXT_ERR_IO : 0;
}
static void set_clut_headers(int enable) {
    uintptr_t base = a9clut_get_aslr_base();
    uint32_t lut_id = enable ? A9CLUT_TXT_HEADER_SLOT    : 0x02008c7bu;
    uint32_t ae_id  = enable ? A9CLUT_TXT_EMPTY          : 0x021c6071u;
    uint32_t in_id  = enable ? A9CLUT_TXT_HEADER_FILE    : 0x0200a927u;
    uint32_t c5_id  = enable ? A9CLUT_TXT_CONFIRM_IMPORT : 0x02006219u;
    uint32_t da_id  = enable ? A9CLUT_TXT_DELALL_PROMPT  : 0x020061b9u;
    volatile uint32_t *p1 = (volatile uint32_t *)(base + 0x05700f08u);
    volatile uint32_t *p2 = (volatile uint32_t *)(base + 0x05700f50u);
    volatile uint32_t *p3 = (volatile uint32_t *)(base + 0x05700f98u);
    volatile uint32_t *q1 = (volatile uint32_t *)(base + 0x05701220u);
    volatile uint32_t *q2 = (volatile uint32_t *)(base + 0x05701268u);
    volatile uint32_t *q3 = (volatile uint32_t *)(base + 0x057012b0u);
    volatile uint32_t *c1 = (volatile uint32_t *)(base + 0x056ffeb8u);
    volatile uint32_t *c2 = (volatile uint32_t *)(base + 0x057001d0u);
    volatile uint32_t *d1 = (volatile uint32_t *)(base + 0x05701418u);
    volatile uint32_t *d2 = (volatile uint32_t *)(base + 0x05701730u);
    if (enable && library_message) { lut_id = library_message; da_id = library_message; }
    *p1 = lut_id; *q1 = lut_id;
    *p2 = ae_id;  *q2 = ae_id;
    *p3 = in_id;  *q3 = in_id;
    *c1 = c5_id;  *c2 = c5_id;
    *d1 = da_id;  *d2 = da_id;
}

static void close_scr7246_flow(void) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (a9clut_ui_scr7246_is_active()) {
        leave_library_wait();
        if (slot_ticket) a9clut_metadata_drop_ticket(slot_ticket);
        slot_ticket = 0;
        set_clut_headers(0);
        ui->scene = 0u;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_INACTIVE, __ATOMIC_RELEASE);
    }
}

/* Stock MENU is consumed by both waiting pages. Only the active custom
 * storage page handles it here. Never wait for a running file operation. */
static int storage_wait_menu(void *controller, uint32_t event, uint32_t scene) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (event != A9CLUT_EVT_KEY_MENU || !controller || registering_wait ||
        ui->scene != scene || (ui->mode != A9CLUT_UIM_SCR_SAVING &&
        (scene != A9CLUT_SCENE_WAIT || ui->mode != A9CLUT_UIM_SCR_SCAN))) return 0;
    uint32_t ticket = wait_ticket;
    leave_library_wait();
    int32_t rc;
    if (a9clut_library_poll(ticket, &rc)) rc = P4L_UNCERTAIN;
    library_message = library_error(rc);
    if (scene == A9CLUT_SCENE_WAIT) {
        ui->scene = A9CLUT_SCENE_SLOT_LIST;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_SLOTS, __ATOMIC_RELEASE);
        set_clut_headers(1);
        ui_route_pop_to(controller, A9CLUT_SCENE_SLOT_LIST);
    } else {
        if (library_message) {
            ui->scene = A9CLUT_SCENE_DELALL_CONFIRM;
            __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_DELALL, __ATOMIC_RELEASE);
            set_clut_headers(1);
        } else {
            close_scr7246_flow();
        }
        ui_route_back(controller);
    }
    return 1;
}

int32_t a9clut_hook_import_wait_dispatch(void *ctrl, const void *msg, uint32_t event) {
    if (storage_wait_menu(ctrl, event, A9CLUT_SCENE_WAIT)) return 1;
    return clut_orig_import_wait_dispatch(ctrl, msg, event);
}

int32_t a9clut_hook_delete_wait_dispatch(void *ctrl, const void *msg, uint32_t event) {
    if (storage_wait_menu(ctrl, event, A9CLUT_SCENE_DELALL_WAIT)) return 1;
    return clut_orig_delete_wait_dispatch(ctrl, msg, event);
}

uintptr_t a9clut_hook_menu_route(void *controller, const uint32_t *scene,
                                 const uint32_t *secondary, const uint32_t *third) {
    uint32_t mid = *clut_native_menu_mid();
    a9clut_ui_state *ui = &g_a9clut_ui;

    if (!controller || !scene) return 0u;

    library_message = 0;
#ifdef A9CLUT_LIBRARY_ONLY
    if (mid == A9CLUT_MENU_SELECT_LOOK) return 0;
#endif
    if (mid == A9CLUT_MENU_SELECT_LOOK && *scene == A9CLUT_SCENE_CL_LIST) {
        close_scr7246_flow();
        (void)a9clut_ui_open_selector();
        return clut_original_menu_route(controller, scene, secondary, third);
    }
    if (mid == A9CLUT_MENU_IMPORT_EDIT && *scene == A9CLUT_SCENE_SLOT_LIST) {
        if (ui->mode == A9CLUT_UIM_SCR_SCAN || ui->mode == A9CLUT_UIM_SCR_SAVING)
            leave_library_wait();
        if (a9clut_ui_cl_is_active()) forget_selector_ticket(ui);
        ui->scr_slot = 0u;
        ui->scr_action_delete = 0u;
        replace_chosen = 0;
        ui->scene = A9CLUT_SCENE_SLOT_LIST;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_SLOTS, __ATOMIC_RELEASE);
        set_clut_headers(1);
        *clut_0008_selected_row() = 0u;
        if (!slot_ticket) {
            slot_result = P4L_OK;
            /* BUSY is transient: the next paint/OK retries the memory read. */
            if (read_slot_rows(ui, 0) == P4L_UNCERTAIN && !request_slot_rows(ui)) return 0;
        }
        return clut_original_menu_route(controller, scene, secondary, third);
    }
    if (mid == A9CLUT_MENU_DELETE_ALL && *scene == A9CLUT_SCENE_DELALL_CONFIRM) {
        /* The confirmation has no slot data to display. Only a confirmed
         * request needs to open the library, on the storage worker. */
        close_scr7246_flow();
        ui->scene = A9CLUT_SCENE_DELALL_CONFIRM;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_DELALL, __ATOMIC_RELEASE);
        set_clut_headers(1);
        return clut_original_menu_route(controller, scene, secondary, third);
    }

    close_scr7246_flow();
    if (a9clut_ui_cl_is_active()) {
        a9clut_ui_close_selector(0);
    }
    return clut_chain_menu_route(controller, scene, secondary, third);
}

int32_t a9clut_hook_pcm_process_event(void *pcm, const void *evt) {
    int closing_selector = 0;
    if ((uintptr_t)evt >= 0x10000u) {
        uint32_t code = *(const uint32_t *)evt;
        if (code == A9CLUT_EVT_PCM_POWER_OFF || code == A9CLUT_EVT_PCM_STANDBY) {
            close_scr7246_flow();
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
            exited_save=reopened_save=reopened_notice=0;
#endif
            /* Standby is not a MENU cancel: restoring a style here queues a
             * new transfer just as the other processor is going to sleep. */
            if (a9clut_ui_cl_is_active()) {
                closing_selector = 1;
                g_a9clut_ui.transition = A9CLUT_UI_CLOSING;
                forget_selector_ticket(&g_a9clut_ui);
                g_a9clut_ui.scene = 0;
                __atomic_store_n(&g_a9clut_ui.mode, A9CLUT_UIM_INACTIVE, __ATOMIC_RELEASE);
            }
            a9clut_hook_power_quiesce();
        }
    }
    int32_t rc = clut_orig_pcm_process_evt(pcm, evt);
    if (closing_selector) g_a9clut_ui.transition = A9CLUT_UI_IDLE;
    return rc;
}

/* --- Chained scr7246_0008 (16-Slot Manager) --- */

void a9clut_hook_slot_list_pres_update(void *presenter) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint8_t *view, *table;
    void *ref;
    uint32_t row, sel;

    if (!a9clut_ui_scr7246_is_active()) {
        clut_chain_slot_list_pres_update(presenter);
        return;
    }
    if (ui->mode != A9CLUT_UIM_SCR_SLOTS) return;
    clut_orig_slot_list_pres_update(presenter);
    if (!presenter) return;
    view = *(uint8_t **)((uint8_t *)presenter + 0x20);
    if (!view) return;
    ref = view + 0x18;
    table = (uint8_t *)clut_native_text_item(&ref);
    if (!table) return;

    int32_t rows = manager_rows(ui, 1);

    sel = *clut_0008_selected_row();
    if (sel >= P4L_SLOTS) sel = ui->scr_slot;
    if (sel >= P4L_SLOTS) sel = 0u;
    ui->scr_slot = sel;
    /* Native scr7246 indexes all rows; six is only the viewport height. */
    *(uint32_t *)(table + 0x219e98) = P4L_SLOTS;
    *(uint32_t *)(table + 0x219e9c) = 6u;
    *(uint32_t *)(table + 0x30)     = sel;

    for (row = 0u; row < P4L_SLOTS; ++row) {
        uint8_t *r = table + row * 0x990u;
        uint32_t idx = row;
        char col1[129];
        const char *nm = rows == P4L_BUSY ? "(Busy)" : "(Unavailable)";
        if (rows == P4L_OK)
            nm = (g_ui_snap_buf.mask & (1u << idx)) ? g_ui_snap_buf.slot[idx].id.name : "(Empty)";
        fmt_slot_label(col1, idx, nm);
        *(uint32_t *)(r + 0x40) = A9CLUT_TXT_FMT_V1;
        clut_native_init_text_slot(r + 0x44);
        clut_native_assign_text(r + 0x44, col1);
        *(uint32_t *)(r + 0x328) = 1u;
        *(uint32_t *)(r + 0x344) = 0xffffffffu;
        *(uint32_t *)(r + 0x348) = 0xffffffffu;
        *(uint32_t *)(r + 0x630) = 0u;
        *(uint32_t *)(r + 0x650) = A9CLUT_TXT_FMT_V1;
        clut_native_init_text_slot(r + 0x654);
        clut_native_assign_text(r + 0x654, nm);
        *(uint32_t *)(r + 0x938) = 1u;
        *(uint32_t *)(r + 0x950) = 0x11u;
        *(uint8_t  *)(r + 0x9a6) = 1u;
        *(uint8_t  *)(r + 0x9a8) = 1u;
    }
}

int a9clut_hook_slot_list_up(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint32_t before, after;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_slot_list_up(controller, msg);
    if (ui->mode != A9CLUT_UIM_SCR_SLOTS || manager_rows(ui, 0) != P4L_OK) return 1;
    before = *clut_0008_selected_row();
    (void)clut_orig_slot_list_up(controller, msg);
    after = *clut_0008_selected_row();
    if (after != before && after < P4L_SLOTS) {
        ui->scr_slot = after;
    } else {
        ui->scr_slot = (ui->scr_slot == 0u) ? (P4L_SLOTS - 1u) : (ui->scr_slot - 1u);
        *clut_0008_selected_row() = ui->scr_slot;
    }
    return 1;
}

int a9clut_hook_slot_list_down(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint32_t before, after;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_slot_list_down(controller, msg);
    if (ui->mode != A9CLUT_UIM_SCR_SLOTS || manager_rows(ui, 0) != P4L_OK) return 1;
    before = *clut_0008_selected_row();
    (void)clut_orig_slot_list_down(controller, msg);
    after = *clut_0008_selected_row();
    if (after != before && after < P4L_SLOTS) {
        ui->scr_slot = after;
    } else {
        ui->scr_slot = (ui->scr_slot + 1u) % P4L_SLOTS;
        *clut_0008_selected_row() = ui->scr_slot;
    }
    return 1;
}

int a9clut_hook_slot_list_touch0(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint32_t after;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_slot_list_touch0(controller, msg);
    if (ui->mode != A9CLUT_UIM_SCR_SLOTS || manager_rows(ui, 0) != P4L_OK) return 1;
    (void)clut_orig_slot_list_touch0(controller, msg);
    after = *clut_0008_selected_row();
    if (after < P4L_SLOTS) {
        ui->scr_slot = after;
    } else if (msg) {
        uint32_t row = *(const uint32_t *)((const uint8_t *)msg + 0x30);
        if (row < P4L_SLOTS) {
            ui->scr_slot = row;
            *clut_0008_selected_row() = row;
        }
    }
    return 1;
}

int a9clut_hook_slot_list_touch1(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint32_t after;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_slot_list_touch1(controller, msg);
    if (ui->mode != A9CLUT_UIM_SCR_SLOTS || manager_rows(ui, 0) != P4L_OK) return 1;
    (void)clut_orig_slot_list_touch1(controller, msg);
    after = *clut_0008_selected_row();
    if (after < P4L_SLOTS) {
        ui->scr_slot = after;
    } else if (msg) {
        uint32_t row = *(const uint32_t *)((const uint8_t *)msg + 0x18);
        if (row < P4L_SLOTS) {
            ui->scr_slot = row;
            *clut_0008_selected_row() = row;
        }
    }
    return 1;
}

int a9clut_hook_slot_list_confirm(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint32_t cur;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_slot_list_confirm(controller, msg);
    if (ui->mode != A9CLUT_UIM_SCR_SLOTS) return 1;
    int32_t rows = manager_rows(ui, 0);
    if (rows != P4L_OK) {
        if (rows == P4L_UNCERTAIN && slot_result == P4L_BUSY)
            (void)request_slot_rows(ui);
        return 1;
    }
    cur = *clut_0008_selected_row();
    if (cur >= P4L_SLOTS) return 1;
    ui->scr_slot = cur;
    replace_chosen = 0;
    if (((ui->occupied_mask >> ui->scr_slot) & 1u) == 0u) {
        ui->scr_action_delete = 0u;
        ui->scene = A9CLUT_SCENE_CARD_SELECT;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_CARD, __ATOMIC_RELEASE);
        ui_route_scene(controller, A9CLUT_SCENE_CARD_SELECT);
    } else {
        ui->scene = A9CLUT_SCENE_SLOT_ACTION;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_ACTION, __ATOMIC_RELEASE);
        ui_route_scene(controller, A9CLUT_SCENE_SLOT_ACTION);
    }
    return 1;
}

int a9clut_hook_slot_list_cancel(void *controller, const void *msg) {
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_slot_list_cancel(controller, msg);
    close_scr7246_flow();
    if (controller && *(void **)((uint8_t *)controller + 0x170)) {
        return clut_orig_slot_list_cancel(controller, msg);
    }
    return 1;
}

int a9clut_hook_slot_action_confirm(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint32_t st;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_slot_action_confirm(controller, msg);
    if (ui->mode != A9CLUT_UIM_SCR_ACTION) return 1;
    st = clut_native_controller_state((uint8_t *)controller + 0x190);
    if (st == 5u) {
        replace_chosen = 1;
        ui->scr_action_delete = 0u;
        ui->scene = A9CLUT_SCENE_CARD_SELECT;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_CARD, __ATOMIC_RELEASE);
        ui_route_scene(controller, A9CLUT_SCENE_CARD_SELECT);
    } else if (st == 4u) {
        ui->scr_action_delete = 1u;
        ui->scene = A9CLUT_SCENE_IMPORT_CONFIRM;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_CONFIRM, __ATOMIC_RELEASE);
        ui_route_scene(controller, A9CLUT_SCENE_IMPORT_CONFIRM);
    } else {
        ui->scene = A9CLUT_SCENE_SLOT_LIST;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_SLOTS, __ATOMIC_RELEASE);
        ui_route_back(controller);
    }
    return 1;
}

int a9clut_hook_slot_action_cancel(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_slot_action_cancel(controller, msg);
    ui->scene = A9CLUT_SCENE_SLOT_LIST;
    __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_SLOTS, __ATOMIC_RELEASE);
    ui_route_back(controller);
    return 1;
}

int a9clut_hook_card_confirm(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint32_t st;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_card_confirm(controller, msg);
    if (ui->mode != A9CLUT_UIM_SCR_CARD) return 1;
    st = clut_native_controller_state((uint8_t *)controller + 0x190);
    if (st != 7u && st != 8u) return 1;
    ui->scr_card = (st == 8u) ? 0u : 1u;
    open_library_wait(controller, A9CLUT_UIM_SCR_SCAN, A9CLUT_SCENE_WAIT,
                      A9CLUT_REQ_SCAN, ui->scr_slot, 0u, ui->scr_card);
    return 1;
}

int a9clut_hook_card_cancel(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_card_cancel(controller, msg);
    ui->scene = A9CLUT_SCENE_SLOT_LIST;
    __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_SLOTS, __ATOMIC_RELEASE);
    ui_route_back(controller);
    return 1;
}

void a9clut_hook_file_pres_update(void *presenter) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    p4l_candidate candidate;
    uint32_t total = 0u, row, sel;
    uint8_t *view, *table;
    void *ref;

    if (!a9clut_ui_scr7246_is_active()) {
        clut_chain_file_pres_update(presenter);
        return;
    }
    clut_orig_file_pres_update(presenter);
    if (!presenter) return;
    view = *(uint8_t **)((uint8_t *)presenter + 0x20);
    if (!view) return;
    ref = view + 0x18;
    table = (uint8_t *)clut_native_text_item(&ref);
    if (!table) return;

    memset(&candidate, 0, sizeof(candidate));
    (void)a9clut_ap_get_candidates(0u, 1u, &candidate, &total);
    if (total > P4L_CANDIDATES) total = P4L_CANDIDATES;
    sel = *clut_0004_selected_row();
    if (sel >= total) sel = total ? total - 1u : 0u;
    ui->scr_cand_count = total;

    *(uint32_t *)(table + 0x219e98) = total;
    *(uint32_t *)(table + 0x219e9c) = 6u;
    *(uint32_t *)(table + 0x30)     = sel;
    for (row = 0u; row < (total > 6u ? total : 6u); ++row) {
        uint8_t *r = table + row * 0x990u;
        if (row >= total) {
            memset(r, 0, 0x990u);
            *(uint32_t *)(r + 0x40)  = 0xffffffffu;
            *(uint32_t *)(r + 0x344) = A9CLUT_TXT_EMPTY;
            *(uint32_t *)(r + 0x650) = 0xffffffffu;
            *(uint8_t  *)(r + 0x9a6) = 0u;
            *(uint8_t  *)(r + 0x9a8) = 0u;
            continue;
        }
        *(uint32_t *)(r + 0x40)  = 0xffffffffu;
        *(uint32_t *)(r + 0x328) = 0u;
        *(uint32_t *)(r + 0x344) = 0x0207a029u;
        clut_native_init_text_slot(r + 0x34c);
        uint32_t observed_total = 0;
        memset(&candidate, 0, sizeof(candidate));
        (void)a9clut_ap_get_candidates(row, 1u, &candidate, &observed_total);
        clut_native_assign_text(r + 0x34c, candidate.filename);
        *(uint32_t *)(r + 0x630) = 1u;
        *(uint32_t *)(r + 0x650) = 0xffffffffu;
        *(uint32_t *)(r + 0x938) = 0u;
        *(uint32_t *)(r + 0x950) = 0xfu;
        *(uint32_t *)(r + 0x970) = 1u;
        *(uint32_t *)(r + 0x974) = (ui->scr_card == 1u) ? 1u : 0u;
        *(uint8_t  *)(r + 0x9a6) = 1u;
        *(uint8_t  *)(r + 0x9a8) = 1u;
    }
}

int a9clut_hook_file_confirm(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_file_confirm(controller, msg);
    if (ui->mode != A9CLUT_UIM_SCR_FILES) return 1;
    if (ui->scr_cand_count == 0u) return 1;
    /* The native row may be stale. Never substitute the first file for an
     * invalid choice: stay editable until the picker supplies a valid row. */
    uint32_t row = *clut_0004_selected_row();
    if (row >= ui->scr_cand_count) return 1;
    ui->scr_file_row = row;
    ui->scr_action_delete = 0u;
    ui->scene = A9CLUT_SCENE_IMPORT_CONFIRM;
    __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_CONFIRM, __ATOMIC_RELEASE);
    ui_route_scene(controller, A9CLUT_SCENE_IMPORT_CONFIRM);
    return 1;
}

int a9clut_hook_file_cancel(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_file_cancel(controller, msg);
    ui->scene = A9CLUT_SCENE_SLOT_LIST;
    __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_SLOTS, __ATOMIC_RELEASE);
    ui_route_pop_to(controller, A9CLUT_SCENE_SLOT_LIST);
    return 1;
}

int a9clut_hook_file_exit(void *controller, const void *msg) {
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_file_menu(controller, msg);
    close_scr7246_flow();
    return clut_chain_file_menu(controller, msg);
}

void a9clut_hook_confirm_pres_update(void *presenter) {
    if (!a9clut_ui_scr7246_is_active()) {
        clut_chain_confirm_pres_update(presenter);
        return;
    }
    set_clut_headers(1);
    clut_orig_confirm_pres_update(presenter);
}

int a9clut_hook_confirm_ok(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint32_t st;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_confirm_ok(controller, msg);
    if (ui->mode != A9CLUT_UIM_SCR_CONFIRM) return 1;
    st = clut_native_controller_state((uint8_t *)controller + 0x190);
    if (st == 7u) {
        if (ui->scr_action_delete) {
            open_library_wait(controller, A9CLUT_UIM_SCR_SAVING, A9CLUT_SCENE_WAIT,
                              A9CLUT_REQ_DELETE, 0u, 1u << ui->scr_slot, 0u);
        } else {
            open_library_wait(controller, A9CLUT_UIM_SCR_SAVING, A9CLUT_SCENE_WAIT,
                              replace_chosen ? A9CLUT_REQ_IMPORT : A9CLUT_REQ_IMPORT_EMPTY,
                              ui->scr_slot, ui->scr_file_row, ui->scr_card);
        }
    } else {
        ui->scene = A9CLUT_SCENE_SLOT_LIST;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_SLOTS, __ATOMIC_RELEASE);
        ui_route_back(controller);
    }
    return 1;
}

int a9clut_hook_confirm_cancel(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_confirm_cancel(controller, msg);
    ui->scene = A9CLUT_SCENE_SLOT_LIST;
    __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_SLOTS, __ATOMIC_RELEASE);
    ui_route_back(controller);
    return 1;
}

int a9clut_hook_wait_tick(void *controller) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_wait_tick(controller);
    if (registering_wait || ui->scene != A9CLUT_SCENE_WAIT ||
        (ui->mode != A9CLUT_UIM_SCR_SCAN && ui->mode != A9CLUT_UIM_SCR_SAVING)) return 1;
    int32_t result;
    if (a9clut_library_poll(wait_ticket, &result)) return 1;
    library_message = library_error(result);
    if (library_message) {
        ui->scene = A9CLUT_SCENE_SLOT_LIST;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_SLOTS, __ATOMIC_RELEASE);
        set_clut_headers(1); ui_route_pop_to(controller, A9CLUT_SCENE_SLOT_LIST);
        return 1;
    }
    if (ui->mode == A9CLUT_UIM_SCR_SCAN) {
        uint32_t total = 0u;
        (void)a9clut_ap_get_candidates(0u, 0u, NULL, &total);
        ui->scr_cand_count = total;
        *clut_0004_file_count1() = total;
        *clut_0004_file_count2() = total;
        *clut_0004_selected_row() = 0u;
        if (total > 0u) {
            ui->scene = A9CLUT_SCENE_FILE_SELECT;
            __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_FILES, __ATOMIC_RELEASE);
            ui_route_scene(controller, A9CLUT_SCENE_FILE_SELECT);
        } else {
            ui->scene = A9CLUT_SCENE_SLOT_LIST;
            __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_SLOTS, __ATOMIC_RELEASE);
            ui_route_pop_to(controller, A9CLUT_SCENE_SLOT_LIST);
        }
    } else {
        (void)read_slot_rows(ui, 0);
        ui->scene = A9CLUT_SCENE_SLOT_LIST;
        __atomic_store_n(&ui->mode, A9CLUT_UIM_SCR_SLOTS, __ATOMIC_RELEASE);
        set_clut_headers(1);
        ui_route_pop_to(controller, A9CLUT_SCENE_SLOT_LIST);
    }
    return 1;
}

void a9clut_hook_delall_pres_update(void *presenter) {
    if (!a9clut_ui_scr7246_is_active()) {
        clut_chain_delall_pres_update(presenter);
        return;
    }
    set_clut_headers(1);
    clut_orig_delall_pres_update(presenter);
}

int a9clut_hook_delall_ok(void *controller, const void *msg) {
    a9clut_ui_state *ui = &g_a9clut_ui;
    uint32_t st;
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_delall_ok(controller, msg);
    if (ui->mode != A9CLUT_UIM_SCR_DELALL) return 1;
    st = clut_native_controller_state((uint8_t *)controller + 0x190);
    if (library_message) {
        library_message = 0; close_scr7246_flow(); ui_route_back(controller); return 1;
    }
    if (st == 6u) {
        open_library_wait(controller, A9CLUT_UIM_SCR_SAVING, A9CLUT_SCENE_DELALL_WAIT,
                          A9CLUT_REQ_DELETE, 0u, 0xFFFFu, 0u);
    } else {
        close_scr7246_flow();
        ui_route_back(controller);
    }
    return 1;
}

int a9clut_hook_delall_wait_tick(void *controller) {
    if (!a9clut_ui_scr7246_is_active()) return clut_chain_delall_wait_tick(controller);
    if (registering_wait || g_a9clut_ui.scene != A9CLUT_SCENE_DELALL_WAIT ||
        g_a9clut_ui.mode != A9CLUT_UIM_SCR_SAVING) return 1;
    int32_t result;
    if (a9clut_library_poll(wait_ticket, &result)) return 1;
    library_message = library_error(result);
    if (library_message) {
        g_a9clut_ui.scene = A9CLUT_SCENE_DELALL_CONFIRM;
        __atomic_store_n(&g_a9clut_ui.mode, A9CLUT_UIM_SCR_DELALL, __ATOMIC_RELEASE);
        set_clut_headers(1); ui_route_back(controller); return 1;
    }
    close_scr7246_flow();
    ui_route_back(controller);
    return 1;
}
