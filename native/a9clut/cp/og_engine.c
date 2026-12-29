#include "og_engine.h"
#include "cp_engine.h"
#include "cache_common.h"

/* ============================================================================
 * Sony ILCE-9M3 (4.00) CP Dual-Pipeline Runtime-Isolated Open Gate Controller
 *
 * Linked strictly into OG_CTL_RX [0x00126F00, 0x00128000) so:
 *   - CLUT_RX_LO [0x00112000, 0x00119000) stays 100% pure a9clut
 *   - LENS_RX    [0x00119000, 0x0011A000) stays 100% pure C30 Lens Unlock
 *   - CLUT_RX_HI [0x0011A000, 0x00126ECC) stays 100% Unicorn-verified OG stubs/tables
 *   - g_a9og_cp  @ 0x00111E88 (64 B) & g_a9og_ob @ 0x00111EC8 (96 B)
 * ============================================================================ */

#define OG_CTL_TEXT __attribute__((section(".og_ctl.text"), noinline))

__attribute__((section(".og_state"), aligned(4), used))
a9og_cp_state g_a9og_cp;

__attribute__((section(".og_ob_state"), aligned(4), used))
uint32_t g_a9og_ob[24];

OG_CTL_TEXT
static void og_zero(void *dst, uint32_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) *p++ = 0u;
}

static inline void og_barrier(void) {
#ifdef __arm__
    __asm__ volatile("dmb ish" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

static inline uint32_t og_next_gen(void) {
    uint32_t g = g_a9og_cp.generation + 1u;
    if (g == 0u) g = 1u;
    g_a9og_cp.generation = g;
    return g;
}

/* Returns 1 if either MOVIE_OBJ_6F or MOVIE_OBJ_70 has active byte (+8) != 0. */
__attribute__((weak, section(".og_ctl.text"), noinline))
uint32_t a9og_cp_movie_standby_active(void) {
#ifdef __arm__
    const volatile uint8_t *obj6f = (const volatile uint8_t *)(uintptr_t)(A9OG_CP_MOVIE_OBJ_6F_VA + 8u);
    const volatile uint8_t *obj70 = (const volatile uint8_t *)(uintptr_t)(A9OG_CP_MOVIE_OBJ_70_VA + 8u);
    return (*obj6f != 0u || *obj70 != 0u) ? 1u : 0u;
#else
    return 0u;
#endif
}

OG_CTL_TEXT
void a9og_cp_boot_init(void) {
    og_zero(&g_a9og_cp, (uint32_t)sizeof(g_a9og_cp));
    og_zero(g_a9og_ob, (uint32_t)sizeof(g_a9og_ob));
    g_a9og_cp.boot_epoch   = 1u;
    g_a9og_cp.generation   = 1u;
    g_a9og_cp.pinned_gen   = 1u;
    g_a9og_cp.acquired_gen = 1u;
    g_a9og_cp.cp_state     = A9OG_CP_OFF;
    og_barrier();
    __atomic_store_n(&g_a9og_cp.initialized, 1u, __ATOMIC_RELEASE);
}

OG_CTL_TEXT
static int og_drive_ss_valid(uint16_t drive, uint8_t ss_prof) {
    if (drive == A9OG_DRIVE_4K_24P || drive == A9OG_DRIVE_4K_30P_25P) {
        return ss_prof == A9OG_SS_CODE_6F_24P;
    }
    if (drive == A9OG_DRIVE_4K_60P_OG) {
        return ss_prof == A9OG_SS_CODE_70_50_60P;
    }
    return 0;
}

OG_CTL_TEXT
static uint16_t og_v1_drive_for(uint8_t ss_prof, uint16_t flags) {
    if (ss_prof == A9OG_SS_CODE_70_50_60P) {
        return (flags & A9OG_FLAG_ENABLE_70_SLOT) ? A9OG_DRIVE_4K_60P_OG : A9OG_DRIVE_NONE;
    }
    if (ss_prof == A9OG_SS_CODE_6F_24P) {
        return A9OG_DRIVE_4K_24P;
    }
    return A9OG_DRIVE_NONE;
}

OG_CTL_TEXT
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
    uint16_t drv        = __atomic_load_n(&g_a9og_cp.selected_drive, __ATOMIC_ACQUIRE);
    rep->last_drive     = drv ? drv : __atomic_load_n(&g_a9og_cp.last_drive_mode, __ATOMIC_ACQUIRE);
    rep->effective_mode = __atomic_load_n(&g_a9og_cp.effective_mode, __ATOMIC_ACQUIRE);
    rep->committed_mode = __atomic_load_n(&g_a9og_cp.committed_mode, __ATOMIC_ACQUIRE);
    rep->cp_state       = __atomic_load_n(&g_a9og_cp.cp_state, __ATOMIC_ACQUIRE);
    rep->slot70_ready   = 1u; /* 0x7E2 / MOVIE_OBJ_70 + Scalar OB silicon-verified */
    rep->redirect_hits  = __atomic_load_n(&g_a9og_cp.redirect_hits, __ATOMIC_ACQUIRE);
}

OG_CTL_TEXT
static void og_try_reply(const a9og_rpc_reply *rep, uint32_t dst) {
    void *payload = NULL;
    if (a9clut_cp_msg_alloc(dst, &payload, sizeof(*rep), 0u) != 0) return;
    a9clut_cp_msg_set_source(payload, A9OG_IPC_MQ_ID);
    cache_copy(payload, rep, sizeof(*rep));
    if (a9clut_cp_msg_send(dst, payload) != 0) {
        a9clut_cp_msg_release(dst, payload);
    }
}

OG_CTL_TEXT
static int32_t og_apply_off(void) {
    /* 1. Disarm fast gate FIRST so all 41 hooks return stock immediately. */
    __atomic_store_n(&g_a9og_cp.og_active, 0u, __ATOMIC_RELEASE);
    og_barrier();

    /* 2. Restore any patched 31-byte Upper RAM delta cleanly back to stock. */
    uint16_t old_drv = g_a9og_cp.upper_ram_drive;
    if (old_drv != 0u) {
        if (a9og_call_upper_ram_delta(old_drv, 1u) != 0u) {
            g_a9og_cp.upper_ram_drive = 0u;
        }
    }
    a9og_call_ob_reset();

    uint32_t gen = og_next_gen();
    g_a9og_cp.staged_mode          = A9OG_MODE_OFF;
    g_a9og_cp.staged_flags         = 0u;
    g_a9og_cp.staged_ss_profile    = A9OG_SS_CODE_6F_24P;
    g_a9og_cp.target_width         = 3840u;
    g_a9og_cp.target_height        = 2160u;
    g_a9og_cp.active_flags         = 0u;
    g_a9og_cp.committed_ss_profile = A9OG_SS_CODE_6F_24P;
    g_a9og_cp.selected_drive       = A9OG_DRIVE_NONE;
    g_a9og_cp.session_id           = 0u;
    g_a9og_cp.pinned_gen           = gen;
    g_a9og_cp.fmt_poll_guard       = 0u;
    g_a9og_cp.reconfig_started     = 0u;
    if (a9og_cp_movie_standby_active()) {
        __atomic_store_n(&g_a9og_cp.reconfig_pending, 1u, __ATOMIC_RELEASE);
        og_barrier();
        __atomic_store_n(&g_a9og_cp.vdf_dirty_mask, (uint8_t)A9OG_VDF_DEV_MASK, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&g_a9og_cp.reconfig_pending, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_a9og_cp.vdf_dirty_mask, 0u, __ATOMIC_RELEASE);
        g_a9og_cp.acquired_gen = gen;
    }
    __atomic_store_n(&g_a9og_cp.committed_mode, A9OG_MODE_OFF, __ATOMIC_RELEASE);
    __atomic_store_n(&g_a9og_cp.effective_mode, A9OG_MODE_OFF, __ATOMIC_RELEASE);
    __atomic_store_n(&g_a9og_cp.cp_state, A9OG_CP_OFF, __ATOMIC_RELEASE);
    og_barrier();
    return A9OG_ST_OK;
}

OG_CTL_TEXT
static int32_t og_apply_on(uint16_t drive, uint8_t ss_prof, uint32_t session_id) {
    if (!og_drive_ss_valid(drive, ss_prof) || session_id == 0u) {
        return A9OG_ST_BAD_ARG;
    }

    /* 1. Gate off during transition so hooks never observe partial fields. */
    __atomic_store_n(&g_a9og_cp.og_active, 0u, __ATOMIC_RELEASE);
    og_barrier();

    /* 2. Undo any different drive's 31-byte Upper RAM delta before applying new one. */
    uint16_t old_drv = g_a9og_cp.upper_ram_drive;
    if (old_drv != 0u && old_drv != drive) {
        if (a9og_call_upper_ram_delta(old_drv, 1u) == 0u) {
            __atomic_store_n(&g_a9og_cp.cp_state, A9OG_CP_FAULT, __ATOMIC_RELEASE);
            return A9OG_ST_STATE;
        }
        g_a9og_cp.upper_ram_drive = 0u;
    }
    if (g_a9og_cp.upper_ram_drive != drive) {
        if (a9og_call_upper_ram_delta(drive, 0u) == 0u) {
            __atomic_store_n(&g_a9og_cp.cp_state, A9OG_CP_FAULT, __ATOMIC_RELEASE);
            return A9OG_ST_STATE;
        }
        g_a9og_cp.upper_ram_drive = drive;
    }

    /* 3. Reset 96 B Scalar OB tracker to clean neutral prior (0x1E00). */
    a9og_call_ob_reset();

    uint32_t gen = og_next_gen();
    g_a9og_cp.session_id           = session_id;
    g_a9og_cp.target_width         = 3840u;
    g_a9og_cp.target_height        = 2560u;
    g_a9og_cp.committed_ss_profile = ss_prof;
    g_a9og_cp.selected_drive       = drive;
    g_a9og_cp.pinned_gen           = gen;
    g_a9og_cp.observed_owner       = 0u;
    g_a9og_cp.fmt_poll_guard       = 0u;
    g_a9og_cp.reconfig_started     = 0u;
    if (a9og_cp_movie_standby_active()) {
        __atomic_store_n(&g_a9og_cp.reconfig_pending, 1u, __ATOMIC_RELEASE);
        og_barrier();
        __atomic_store_n(&g_a9og_cp.vdf_dirty_mask, (uint8_t)A9OG_VDF_DEV_MASK, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&g_a9og_cp.reconfig_pending, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_a9og_cp.vdf_dirty_mask, 0u, __ATOMIC_RELEASE);
        g_a9og_cp.acquired_gen = gen;
    }
    __atomic_store_n(&g_a9og_cp.committed_mode, A9OG_MODE_4K32, __ATOMIC_RELEASE);
    __atomic_store_n(&g_a9og_cp.effective_mode, A9OG_MODE_OFF, __ATOMIC_RELEASE);
    __atomic_store_n(&g_a9og_cp.cp_state, A9OG_CP_ACTIVE, __ATOMIC_RELEASE);
    og_barrier();
    /* 4. Publish og_active = 1 LAST after all invariants hold. */
    __atomic_store_n(&g_a9og_cp.og_active, 1u, __ATOMIC_RELEASE);
    og_barrier();
    return A9OG_ST_OK;
}

/* Returns 1 if consumed as an OG RPC packet (v1/v2), 0 to leave for other handlers. */
OG_CTL_TEXT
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
    if ((req->proto_ver != A9OG_RPC_PROTO_VER && req->proto_ver != A9OG_RPC_PROTO_VER_V2) ||
        req->seq == 0u) {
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
        status = og_apply_off();
        break;

    case A9OG_OP_SET_CONFIG:
        if (req->boot_epoch != 0u && req->boot_epoch != g_a9og_cp.boot_epoch) {
            status = A9OG_ST_EPOCH;
            break;
        }
        if (req->expected_gen != 0u &&
            req->expected_gen != __atomic_load_n(&g_a9og_cp.generation, __ATOMIC_ACQUIRE)) {
            status = A9OG_ST_STATE;
            break;
        }
        if (req->mode == A9OG_MODE_OFF) {
            status = og_apply_off();
        } else if (req->mode == A9OG_MODE_4K32) {
            if (req->width != 3840u || req->height != 2560u) {
                status = A9OG_ST_BAD_ARG;
                break;
            }
            uint16_t drive = req->flags;
            status = og_apply_on(drive, req->ss_profile, req->session_id);
        } else {
            status = A9OG_ST_UNSUPPORTED;
        }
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
        if (req->mode != A9OG_MODE_4K32 || req->width != 3840u || req->height != 2560u) {
            status = (req->mode == A9OG_MODE_57K32) ? A9OG_ST_UNSUPPORTED : A9OG_ST_BAD_ARG;
            break;
        }
        {
            uint16_t drv = (req->proto_ver == A9OG_RPC_PROTO_VER_V2)
                         ? req->flags
                         : og_v1_drive_for(req->ss_profile, req->flags);
            if (!og_drive_ss_valid(drv, req->ss_profile) || req->session_id == 0u) {
                status = A9OG_ST_BAD_ARG;
                break;
            }
            g_a9og_cp.staged_mode       = req->mode;
            g_a9og_cp.staged_flags      = drv;
            g_a9og_cp.staged_ss_profile = req->ss_profile;
            g_a9og_cp.target_width      = req->width;
            g_a9og_cp.target_height     = req->height;
            g_a9og_cp.session_id        = req->session_id;
            __atomic_store_n(&g_a9og_cp.cp_state, A9OG_CP_ARMED, __ATOMIC_RELEASE);
            og_barrier();
            status = A9OG_ST_OK;
        }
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
        status = og_apply_on(g_a9og_cp.staged_flags, g_a9og_cp.staged_ss_profile, g_a9og_cp.session_id);
        break;

    default:
        status = A9OG_ST_BAD_ARG;
        break;
    }

    og_init_reply(&rep, req, status);
    og_try_reply(&rep, msg_src);
    return 1;
}

/* Post-hook called from a9og_gate_startset_wrap (0x00323800) right after 0x0011A100. */
OG_CTL_TEXT
__attribute__((retain))
void a9og_cp_on_startset_done(uint32_t mode_code, const uint32_t *movie_obj) {
    if (!__atomic_load_n(&g_a9og_cp.initialized, __ATOMIC_ACQUIRE)) return;
    uint32_t drive = movie_obj ? movie_obj[4] : 0u;
    if (__atomic_load_n(&g_a9og_cp.og_active, __ATOMIC_ACQUIRE) == 0u) {
        __atomic_store_n(&g_a9og_cp.last_drive_mode, (uint16_t)drive, __ATOMIC_RELEASE);
        __atomic_store_n(&g_a9og_cp.last_mode_code, (uint16_t)mode_code, __ATOMIC_RELEASE);
        __atomic_store_n(&g_a9og_cp.effective_mode, A9OG_MODE_OFF, __ATOMIC_RELEASE);
    }
    uint32_t gen = __atomic_load_n(&g_a9og_cp.generation, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_a9og_cp.acquired_gen, gen, __ATOMIC_RELEASE);
    __atomic_store_n(&g_a9og_cp.fmt_poll_guard, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_a9og_cp.reconfig_started, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_a9og_cp.reconfig_pending, 0u, __ATOMIC_RELEASE);
}

/* Called from a9og_gate_drive_cmp (0x0052DC76): returns 1 to force config mismatch (0). */
OG_CTL_TEXT
__attribute__((retain))
uint32_t a9og_cp_should_force_reconfig(void) {
    if (!__atomic_load_n(&g_a9og_cp.initialized, __ATOMIC_ACQUIRE)) return 0u;
    if (__atomic_load_n(&g_a9og_cp.reconfig_pending, __ATOMIC_ACQUIRE) != 0u) {
        __atomic_store_n(&g_a9og_cp.reconfig_started, 1u, __ATOMIC_RELEASE);
        return 1u;
    }
    return 0u;
}

/* Called from a9og_gate_fmt_complete (0x00385360): returns 1 to hold completion one more tick. */
OG_CTL_TEXT
__attribute__((retain))
uint32_t a9og_cp_should_hold_fmt_done(void) {
    if (!__atomic_load_n(&g_a9og_cp.initialized, __ATOMIC_ACQUIRE)) return 0u;
    if (__atomic_load_n(&g_a9og_cp.reconfig_pending, __ATOMIC_ACQUIRE) == 0u) return 0u;
    uint16_t g = g_a9og_cp.fmt_poll_guard;
    if (g >= A9OG_CP_FMT_WATCHDOG) {
        __atomic_store_n(&g_a9og_cp.reconfig_pending, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_a9og_cp.reconfig_started, 0u, __ATOMIC_RELEASE);
        return 0u;
    }
    g_a9og_cp.fmt_poll_guard = (uint16_t)(g + 1u);
    return 1u;
}

/* Called from a9og_gate_vdf_outv (0x001FE13A) right before DevCmdOutv::vt+0x24..0x34.
 * Runs Sony's native VDF display-rect recompute (0x007256D6 -> 0x1FB950/0x7251B8 ->
 * 0x1FB624/0x11AF80 -> vt+0x484/vt+0x638 -> 0x2001/0xF048 [UpdYuv] + 0x1FD180) once
 * per active display device after an in-Movie OG <-> non-OG Start-Set re-acquire. */
OG_CTL_TEXT
__attribute__((retain))
void a9og_cp_maybe_refresh_vdf(uint32_t dev_id, void *subsys) {
    if (!subsys || dev_id == 0u || (dev_id & ~A9OG_VDF_DEV_MASK) != 0u) return;
    if (!__atomic_load_n(&g_a9og_cp.initialized, __ATOMIC_ACQUIRE)) return;
    if (__atomic_load_n(&g_a9og_cp.reconfig_pending, __ATOMIC_ACQUIRE) != 0u) return;
    if (!a9og_cp_movie_standby_active()) return;

    uint8_t bit = (uint8_t)dev_id;
    if ((__atomic_load_n(&g_a9og_cp.vdf_dirty_mask, __ATOMIC_ACQUIRE) & bit) == 0u) return;
    if (a9og_stock_vdf_is_active(dev_id, subsys) != 1u) return;

    /* Atomically claim this display device's refresh bit (safe across LCD + HDMI tasks). */
    uint8_t prev = __atomic_fetch_and(&g_a9og_cp.vdf_dirty_mask, (uint8_t)~bit, __ATOMIC_ACQ_REL);
    if ((prev & bit) == 0u) return;

    uint32_t scratch = 0u;
    a9og_stock_vdf_recompute(&scratch, dev_id, subsys);
    (void)__atomic_fetch_add(&g_a9og_cp.vdf_refresh_hits, 1u, __ATOMIC_RELAXED);
}
