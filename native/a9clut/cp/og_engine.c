#include "og_engine.h"
#include "cp_engine.h"
#include "cache_common.h"

/* ============================================================================
 * Sony ILCE-9M3 (4.00) CP 3-State Open Gate Engine & OG RPC v1 Dispatcher
 *
 * Strictly volatile RAM control block (64 B in CLUT_RW). Every boot starts in
 * A9OG_MODE_OFF (16:9 stock). Zero writes to Seg 2 RO, 0xff2780, DFE DRAM
 * (0xe3000470), or any of the 16 NVRAM saved RAM blocks (0x1b03048..).
 * ============================================================================ */

a9og_cp_state g_a9og_cp;

static void og_zero(void *dst, uint32_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) *p++ = 0u;
}

static inline void og_barrier(void) {
#ifdef __arm__
    __asm__ volatile("dmb sy" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

void a9og_cp_boot_init(void) {
    og_zero(&g_a9og_cp, (uint32_t)sizeof(g_a9og_cp));
    g_a9og_cp.boot_epoch  = 1u;
    g_a9og_cp.cp_state    = A9OG_CP_OFF;
    og_barrier();
    __atomic_store_n(&g_a9og_cp.initialized, 1u, __ATOMIC_RELEASE);
}

static int og_tuple_valid(uint8_t mode, uint16_t w, uint16_t h, uint8_t ss_prof, uint16_t flags) {
    if (mode == A9OG_MODE_OFF) {
        return (w == 0u && h == 0u) || (w == 3840u && h == 2160u);
    }
    if (mode == A9OG_MODE_4K32) {
        if (w != 3840u || h != 2560u) return 0;
        if (ss_prof == A9OG_SS_CODE_6F_24P) return 1;
        if (ss_prof == A9OG_SS_CODE_70_50_60P) {
            return (flags & A9OG_FLAG_ENABLE_70_SLOT) != 0u && a9og_ss_70_ready != 0u;
        }
        return 0;
    }
    if (mode == A9OG_MODE_57K32) {
        if (w != 5760u || h != 3840u) return 0;
        return ss_prof == A9OG_SS_CODE_6F_24P;
    }
    return 0;
}

static void og_init_reply(a9og_rpc_reply *rep, const a9og_rpc_req *req, int32_t status) {
    og_zero(rep, (uint32_t)sizeof(*rep));
    rep->msg_type       = 1u;
    rep->op             = req->op;
    rep->api_id         = A9OG_IPC_API_ID;
    rep->magic          = A9OG_RPC_MAGIC;
    rep->seq            = req->seq;
    rep->status         = status;
    rep->generation     = __atomic_load_n(&g_a9og_cp.generation, __ATOMIC_ACQUIRE);
    rep->boot_epoch     = g_a9og_cp.boot_epoch;
    rep->last_drive     = __atomic_load_n(&g_a9og_cp.last_drive_mode, __ATOMIC_ACQUIRE);
    rep->effective_mode = __atomic_load_n(&g_a9og_cp.effective_mode, __ATOMIC_ACQUIRE);
    rep->committed_mode = __atomic_load_n(&g_a9og_cp.committed_mode, __ATOMIC_ACQUIRE);
    rep->cp_state       = __atomic_load_n(&g_a9og_cp.cp_state, __ATOMIC_ACQUIRE);
    rep->slot70_ready   = a9og_ss_70_ready;
    rep->redirect_hits  = __atomic_load_n(&g_a9og_cp.redirect_hits, __ATOMIC_ACQUIRE);
}

static void og_try_reply(const a9og_rpc_reply *rep, uint32_t dst) {
    void *payload = NULL;
    if (a9clut_cp_msg_alloc(dst, &payload, sizeof(*rep), 0u) != 0) return;
    a9clut_cp_msg_set_source(payload, A9OG_IPC_MQ_ID);
    cache_copy(payload, rep, sizeof(*rep));
    if (a9clut_cp_msg_send(dst, payload) != 0) {
        a9clut_cp_msg_release(dst, payload);
    }
}

/* Returns 1 if consumed as an OG RPC v1 packet, 0 to leave for other handlers. */
int32_t a9og_cp_rpc_handle(const void *msg, int32_t msg_size, uint32_t msg_src) {
    if (!msg || msg_src != A9OG_IPC_AP_SRC_ID) return 0;
    const a9og_rpc_req *req = (const a9og_rpc_req *)msg;
    if (req->msg_type != 5u || req->api_id != A9OG_IPC_API_ID) return 0;
    if (msg_size < 8 || req->magic != A9OG_RPC_MAGIC) return 0;
    if (msg_size != (int32_t)sizeof(*req)) {
        a9og_rpc_reply rep;
        og_init_reply(&rep, req, A9OG_ST_BAD_ARG);
        og_try_reply(&rep, msg_src);
        return 1;
    }

    a9og_rpc_reply rep;
    if (!__atomic_load_n(&g_a9og_cp.initialized, __ATOMIC_ACQUIRE)) {
        og_init_reply(&rep, req, A9OG_ST_NOT_READY);
        og_try_reply(&rep, msg_src);
        return 1;
    }
    if (req->proto_ver != A9OG_RPC_PROTO_VER || req->seq == 0u) {
        og_init_reply(&rep, req, A9OG_ST_BAD_ARG);
        og_try_reply(&rep, msg_src);
        return 1;
    }

    int32_t status = A9OG_ST_OK;

    switch (req->op) {
    case A9OG_OP_STATUS:
        status = A9OG_ST_OK;
        break;

    case A9OG_OP_RESTORE:
        if (req->boot_epoch != 0u && req->boot_epoch != g_a9og_cp.boot_epoch) {
            status = A9OG_ST_EPOCH;
            break;
        }
        g_a9og_cp.staged_mode          = A9OG_MODE_OFF;
        g_a9og_cp.staged_flags         = 0u;
        g_a9og_cp.staged_ss_profile    = A9OG_SS_CODE_6F_24P;
        g_a9og_cp.target_width         = 3840u;
        g_a9og_cp.target_height        = 2160u;
        g_a9og_cp.active_flags         = 0u;
        g_a9og_cp.committed_ss_profile = A9OG_SS_CODE_6F_24P;
        g_a9og_cp.session_id           = 0u;
        __atomic_store_n(&g_a9og_cp.committed_mode, A9OG_MODE_OFF, __ATOMIC_RELEASE);
        __atomic_store_n(&g_a9og_cp.effective_mode, A9OG_MODE_OFF, __ATOMIC_RELEASE);
        __atomic_store_n(&g_a9og_cp.cp_state, A9OG_CP_OFF, __ATOMIC_RELEASE);
        __atomic_add_fetch(&g_a9og_cp.generation, 1u, __ATOMIC_ACQ_REL);
        og_barrier();
        status = A9OG_ST_OK;
        break;

    case A9OG_OP_PREPARE:
        if (req->boot_epoch != g_a9og_cp.boot_epoch) {
            status = A9OG_ST_EPOCH;
            break;
        }
        if (req->expected_gen != __atomic_load_n(&g_a9og_cp.generation, __ATOMIC_ACQUIRE)) {
            status = A9OG_ST_STATE;
            break;
        }
        if (req->mode != A9OG_MODE_4K32 && req->mode != A9OG_MODE_57K32) {
            status = A9OG_ST_BAD_ARG;
            break;
        }
        if (req->ss_profile == A9OG_SS_CODE_70_50_60P &&
            (!(req->flags & A9OG_FLAG_ENABLE_70_SLOT) || !a9og_ss_70_ready)) {
            status = A9OG_ST_UNSUPPORTED;
            break;
        }
        if (!og_tuple_valid(req->mode, req->width, req->height, req->ss_profile, req->flags)) {
            status = A9OG_ST_BAD_ARG;
            break;
        }
        g_a9og_cp.staged_mode       = req->mode;
        g_a9og_cp.staged_flags      = req->flags;
        g_a9og_cp.staged_ss_profile = req->ss_profile;
        g_a9og_cp.target_width      = req->width;
        g_a9og_cp.target_height     = req->height;
        g_a9og_cp.session_id        = req->session_id;
        __atomic_store_n(&g_a9og_cp.cp_state, A9OG_CP_ARMED, __ATOMIC_RELEASE);
        og_barrier();
        status = A9OG_ST_OK;
        break;

    case A9OG_OP_COMMIT:
        if (req->boot_epoch != g_a9og_cp.boot_epoch) {
            status = A9OG_ST_EPOCH;
            break;
        }
        if (__atomic_load_n(&g_a9og_cp.cp_state, __ATOMIC_ACQUIRE) != A9OG_CP_ARMED ||
            req->expected_gen != __atomic_load_n(&g_a9og_cp.generation, __ATOMIC_ACQUIRE) ||
            req->mode != g_a9og_cp.staged_mode ||
            req->ss_profile != g_a9og_cp.staged_ss_profile ||
            req->session_id != g_a9og_cp.session_id) {
            status = A9OG_ST_STATE;
            break;
        }
        g_a9og_cp.active_flags         = g_a9og_cp.staged_flags;
        g_a9og_cp.committed_ss_profile = g_a9og_cp.staged_ss_profile;
        __atomic_store_n(&g_a9og_cp.committed_mode, g_a9og_cp.staged_mode, __ATOMIC_RELEASE);
        __atomic_store_n(&g_a9og_cp.cp_state, A9OG_CP_ACTIVE, __ATOMIC_RELEASE);
        __atomic_add_fetch(&g_a9og_cp.generation, 1u, __ATOMIC_ACQ_REL);
        og_barrier();
        status = A9OG_ST_OK;
        break;

    default:
        status = A9OG_ST_BAD_ARG;
        break;
    }

    og_init_reply(&rep, req, status);
    og_try_reply(&rep, msg_src);
    return 1;
}

/* Hook 1 backend @ 0x00323800 (runs strictly BEFORE 0x323804 copies +0x34..+0x40).
 * Atomically latches committed_mode -> effective_mode inside Movie entry, closing
 * the 0x3237f6 running==0 race window. Non-target modes stay 100% stock. */
__attribute__((retain))
const void *a9og_cp_select_startset(uint32_t mode_code,
                                    const uint32_t *movie_obj,
                                    const void *stock_bundle) {
    if (!__atomic_load_n(&g_a9og_cp.initialized, __ATOMIC_ACQUIRE)) {
        return stock_bundle;
    }
    uint32_t drive_mode = movie_obj ? movie_obj[4] : 0u; /* Movie obj +0x10 */
    __atomic_store_n(&g_a9og_cp.last_drive_mode, (uint16_t)drive_mode, __ATOMIC_RELEASE);
    __atomic_store_n(&g_a9og_cp.last_mode_code, (uint16_t)mode_code, __ATOMIC_RELEASE);

    uint8_t committed = __atomic_load_n(&g_a9og_cp.committed_mode, __ATOMIC_ACQUIRE);
    if (committed == A9OG_MODE_OFF) {
        __atomic_store_n(&g_a9og_cp.effective_mode, A9OG_MODE_OFF, __ATOMIC_RELEASE);
        return stock_bundle;
    }

    /* 0x6f (0xfcc0c0) path: 4K 3:2 & 5.7K 3:2 on NTSC 23.98p (drive 0x8c0) */
    if (mode_code == A9OG_SS_CODE_6F_24P &&
        drive_mode == A9OG_DRIVE_4K_24P &&
        g_a9og_cp.committed_ss_profile == A9OG_SS_CODE_6F_24P &&
        (committed == A9OG_MODE_4K32 || committed == A9OG_MODE_57K32)) {
        __atomic_store_n(&g_a9og_cp.effective_mode, committed, __ATOMIC_RELEASE);
        __atomic_add_fetch(&g_a9og_cp.redirect_hits, 1u, __ATOMIC_RELAXED);
        return &a9og_ss_6f_114_bundle;
    }

    /* Reserved 0x70 (0xfcc0d0) path: 4K 3:2 50p/59.94p (drive 0x7e0) */
    if (mode_code == A9OG_SS_CODE_70_50_60P &&
        drive_mode == A9OG_DRIVE_4K_60P_50P &&
        committed == A9OG_MODE_4K32 &&
        g_a9og_cp.committed_ss_profile == A9OG_SS_CODE_70_50_60P &&
        (g_a9og_cp.active_flags & A9OG_FLAG_ENABLE_70_SLOT) != 0u &&
        a9og_ss_70_ready != 0u) {
        __atomic_store_n(&g_a9og_cp.effective_mode, committed, __ATOMIC_RELEASE);
        __atomic_add_fetch(&g_a9og_cp.redirect_hits, 1u, __ATOMIC_RELAXED);
        return &a9og_ss_70_reserved_bundle;
    }

    /* Any non-matching drive mode (e.g. 0x820, 0x2820, 0x28c0, stills): fall
     * back cleanly to stock without leaking Open Gate state. */
    __atomic_store_n(&g_a9og_cp.effective_mode, A9OG_MODE_OFF, __ATOMIC_RELEASE);
    return stock_bundle;
}

/* Hook 2 backend @ 0x005131EE: enable 4-scaler split strictly for 5.7K 3:2. */
__attribute__((retain))
uint32_t a9og_cp_want_4_scalers(void) {
    if (!__atomic_load_n(&g_a9og_cp.initialized, __ATOMIC_ACQUIRE)) return 0u;
    uint8_t eff = __atomic_load_n(&g_a9og_cp.effective_mode, __ATOMIC_ACQUIRE);
    if (eff == A9OG_MODE_57K32) {
        __atomic_add_fetch(&g_a9og_cp.split4_hits, 1u, __ATOMIC_RELAXED);
        return 1u;
    }
    return 0u;
}
