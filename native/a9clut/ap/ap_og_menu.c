#include "ap_og_menu.h"

/* ============================================================================
 * Sony ILCE-9M3 (4.00) AP Movie-Mode 3-State Open Gate Menu & Session Bridge
 *
 * Places packed Sony menu structs in .clut_rw on AArch64 firmware builds and
 * normal data on host builds (-DA9OG_HOST_TEST) for zero-friction unit testing.
 * ============================================================================ */

#ifdef A9OG_HOST_TEST
#define A9OG_RW_SEC
#else
#define A9OG_RW_SEC __attribute__((section(".clut_rw"), used))
#endif

static a9og_ap_state_t g_a9og_ap;

static void og_ap_zero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) *p++ = 0u;
}

static void og_ap_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
}

static uint32_t og_next_seq(void) {
    uint32_t s = __atomic_add_fetch(&g_a9og_ap.seq, 1u, __ATOMIC_ACQ_REL);
    return s ? s : __atomic_add_fetch(&g_a9og_ap.seq, 1u, __ATOMIC_ACQ_REL);
}

void a9og_ap_init(void) {
    og_ap_zero(&g_a9og_ap, sizeof(g_a9og_ap));
    g_a9og_ap.cp_boot_epoch = 1u;
    g_a9og_ap.selected_mode = A9OG_MODE_OFF;
    g_a9og_ap.latched_mode  = A9OG_MODE_OFF;
    g_a9og_ap.session_state = A9OG_SES_OFF;
    g_a9og_ap.ss_profile    = A9OG_SS_CODE_6F_24P;
}

a9og_ap_state_t *a9og_ap_get_state(void) {
    return &g_a9og_ap;
}

uint32_t a9og_menu_avail_cb(void) {
    return 1u;
}

/* Native enable_cb: 0 = selectable, 1 = grayed out (locked during REC/DRAIN) */
uint32_t a9og_menu_enable_cb(void) {
    uint8_t st = __atomic_load_n(&g_a9og_ap.session_state, __ATOMIC_ACQUIRE);
    return (st == A9OG_SES_PREPARING || st == A9OG_SES_READY ||
            st == A9OG_SES_ACTIVE || st == A9OG_SES_DRAINING ||
            st == A9OG_SES_RESTORING) ? 1u : 0u;
}

static uint32_t a9og_opt_always_avail(void) { return 1u; }
static uint32_t a9og_opt_not_blocked(void)  { return a9og_menu_enable_cb(); }

uint32_t a9og_menu_getter(void) {
    uint8_t m = __atomic_load_n(&g_a9og_ap.selected_mode, __ATOMIC_ACQUIRE);
    return m <= A9OG_MODE_57K32 ? (uint32_t)m : (uint32_t)A9OG_MODE_OFF;
}

void a9og_menu_setter(uint32_t raw_val) {
    if (a9og_menu_enable_cb() != 0u) return; /* Deny changes while recording/draining */
    uint8_t next = (raw_val <= A9OG_MODE_57K32) ? (uint8_t)raw_val : (uint8_t)A9OG_MODE_OFF;
    __atomic_store_n(&g_a9og_ap.selected_mode, next, __ATOMIC_RELEASE);
    __atomic_store_n(&g_a9og_ap.session_state,
                     next == A9OG_MODE_OFF ? A9OG_SES_OFF : A9OG_SES_ARMED,
                     __ATOMIC_RELEASE);
}

#define OG_OPT_ENTRY(opt_id, lbl_id, raw) \
    { \
        .option_id   = (opt_id), \
        .label_id    = (lbl_id), \
        .pad08       = 0xffffffffu, \
        .desc_id     = A9OG_TXT_DESC, \
        .pad10       = 0xffffffffu, \
        .invalid_scn = 0x48bu, \
        .flags18     = { 0x0001000100010101ULL, 0x0001000100010001ULL, \
                         0x0001000100010001ULL, 0x0001000100010001ULL, \
                         0x0001000100010001ULL }, \
        .pad40       = 0xffffffffffffffffULL, \
        .pad48       = 0xffffffffffffffffULL, \
        .avail_cb    = (uintptr_t)a9og_opt_always_avail, \
        .raw_val     = (raw), \
        .kind_word   = 0x801u, \
        .flags60     = 0x4103ULL, \
        .enable_cb   = (uintptr_t)a9og_opt_not_blocked, \
        .flagsa0     = 0x20000001ULL, \
    }

A9OG_RW_SEC
a9og_option_rec_t a9og_menu_options[A9OG_OPT_COUNT] = {
    OG_OPT_ENTRY(A9OG_OPT_OFF,   A9OG_TXT_OPT_OFF,   A9OG_MODE_OFF),
    OG_OPT_ENTRY(A9OG_OPT_4K32,  A9OG_TXT_OPT_4K32,  A9OG_MODE_4K32),
    OG_OPT_ENTRY(A9OG_OPT_57K32, A9OG_TXT_OPT_57K32, A9OG_MODE_57K32),
};
#undef OG_OPT_ENTRY

A9OG_RW_SEC
a9og_leaf_rec_t a9og_movie_spec_leaf = {
    .title_id       = A9OG_TXT_TITLE,
    .pad04          = 0xffffffffu,
    .pad08          = 0xffffffffu,
    .desc_id        = A9OG_TXT_DESC,
    .pad10          = 0xffffffffu,
    .invalid_parent = 0x973u,
    .alias18        = 0x2000000120000001ULL,
    .scene1         = A9OG_SCENE_SETTING_LIST,
    .scene2         = A9OG_SCENE_INVALID,
    .flags28        = { 0x0001000100010101ULL, 0x0001000100010001ULL,
                        0x0001000100010001ULL, 0x0001000100010001ULL,
                        0x0001000100010001ULL },
    .opt_count      = A9OG_OPT_COUNT,
    .opt_array      = (uintptr_t)a9og_menu_options,
    .pad60          = 0xffffffffu,
    .kind_word      = 0x801u,
    .flags68        = 0x4103ULL,
    .avail_cb       = (uintptr_t)a9og_menu_avail_cb,
    .getter_cb      = (uintptr_t)a9og_menu_getter,
    .setter_cb      = (uintptr_t)a9og_menu_setter,
    .cb88           = 0u,
    .has_opts90     = 1u,
    .enable_cb      = (uintptr_t)a9og_menu_enable_cb,
    .tag_b8         = 0x4103u,
    .parent_bc      = 0x973u,
};

A9OG_RW_SEC
a9og_profile_rec_t a9og_movie_spec_profile = {
    .id       = A9OG_MENU_MOVIE_SPEC,
    .title_id = 0x0200a003u,
    .flags08  = { 0x000100010200a003ULL, 0x0000000000000001ULL,
                  0x0001000100010001ULL, 0x0000000000010000ULL },
    .pad28    = 1ULL,
    .neg30    = 0xffffffffffffffffULL,
    .neg38    = 0xffffffffffffffffULL,
    .avail_cb = (uintptr_t)a9og_menu_avail_cb,
    .flags58  = 0x0000001900004103ULL,
    .flags60  = 0x0000333700000858ULL,
};

A9OG_RW_SEC
a9og_screen_1b_cloned_t a9og_screen_1b_cloned;

/* Clone stock Screen 0x1B (header 0x10 B + 6 slots of 0x18 B) into a 7-slot
 * private list, inserting A9OG_MENU_MOVIE_SPEC at index 5 (between 0x204 and
 * 0x210) while keeping all 6 stock triples intact. Returns 1 on success. */
int a9og_ap_clone_screen_1b(const void *stock_screen_1b, a9og_screen_1b_cloned_t *out) {
    if (!stock_screen_1b || !out) return 0;
    const uint32_t *hdr = (const uint32_t *)stock_screen_1b;
    if (hdr[0] != A9OG_AP_SCREEN_1B_ID ||
        hdr[1] != A9OG_AP_SCREEN_1B_TITLE ||
        hdr[2] != A9OG_AP_STOCK_SLOTS) {
        return 0;
    }
    const a9og_screen_slot_t *src_slots =
        (const a9og_screen_slot_t *)((const uint8_t *)stock_screen_1b + 0x10u);

    og_ap_zero(out, sizeof(*out));
    out->screen_id  = hdr[0];
    out->title_id   = hdr[1];
    out->slot_count = A9OG_AP_CLONED_SLOTS;
    out->flags      = hdr[3];

    /* Slots 0..4 unchanged (0x200..0x204) */
    for (uint32_t i = 0; i < A9OG_AP_SLOT_INSERT_IDX; ++i) {
        og_ap_copy(&out->slots[i], &src_slots[i], sizeof(a9og_screen_slot_t));
    }
    /* Slot 5: volatile Open Gate 3-state leaf (0x203 pointer convention) */
    out->slots[A9OG_AP_SLOT_INSERT_IDX].slot_id  = A9OG_MENU_MOVIE_SPEC;
    out->slots[A9OG_AP_SLOT_INSERT_IDX].leaf_ptr = (uint64_t)(uintptr_t)&a9og_movie_spec_leaf;
    out->slots[A9OG_AP_SLOT_INSERT_IDX].aux_ptr  = 0u;

    /* Slot 6: displaced stock slot 5 (0x210) */
    og_ap_copy(&out->slots[A9OG_AP_SLOT_INSERT_IDX + 1u],
               &src_slots[A9OG_AP_SLOT_INSERT_IDX],
               sizeof(a9og_screen_slot_t));
    return 1;
}

/* Check camera preconditions for desired Open Gate mode and resolve Start-Set
 * profile (0x6F for 23.98p, or opt-in 0x70 for 50p/59.94p once qualified). */
int a9og_ap_check_eligibility(uint8_t desired_mode, const a9og_ap_env_t *env,
                              uint8_t *out_ss_profile) {
    if (!env || !out_ss_profile) return 0;
    if (desired_mode == A9OG_MODE_OFF) {
        *out_ss_profile = A9OG_SS_CODE_6F_24P;
        return 1;
    }
    if (!env->in_movie_mode || env->apsc_s35_on ||
        env->steadyshot_active || env->proxy_on) {
        return 0;
    }
    if (desired_mode == A9OG_MODE_4K32) {
        if (env->codec_kind > 2u) return 0; /* HS (0), S (1), S-I (2) */
        if (env->is_ntsc && env->fps_code == 24u) {
            *out_ss_profile = A9OG_SS_CODE_6F_24P;
            return 1;
        }
        /* Reserved 0x70 slot (50p PAL / 59.94p NTSC): requires explicit opt-in
         * AND CP slot70_ready, excluding S-I 500M/600M until qualified. */
        if (env->allow_70_slot && g_a9og_ap.cp_slot70_ready && env->codec_kind <= 1u &&
            ((!env->is_ntsc && env->fps_code == 50u) ||
             (env->is_ntsc && env->fps_code == 60u))) {
            *out_ss_profile = A9OG_SS_CODE_70_50_60P;
            return 1;
        }
        return 0;
    }
    if (desired_mode == A9OG_MODE_57K32) {
        /* Kit 0.14 5.7K preconditions: NTSC 23.98p, HS/S only (no S-I), no HDMI */
        if (!env->is_ntsc || env->fps_code != 24u ||
            env->codec_kind > 1u || env->hdmi_connected) {
            return 0;
        }
        *out_ss_profile = A9OG_SS_CODE_6F_24P;
        return 1;
    }
    return 0;
}

int a9og_ap_on_prepare_rec(const a9og_ap_env_t *env) {
    uint8_t st = __atomic_load_n(&g_a9og_ap.session_state, __ATOMIC_ACQUIRE);
    uint8_t desired = __atomic_load_n(&g_a9og_ap.selected_mode, __ATOMIC_ACQUIRE);
    if (desired == A9OG_MODE_OFF) return 0;
    if (st != A9OG_SES_ARMED) return 0;

    uint8_t prof = A9OG_SS_CODE_6F_24P;
    if (!a9og_ap_check_eligibility(desired, env, &prof)) return 0;

    g_a9og_ap.latched_mode = desired;
    g_a9og_ap.ss_profile   = prof;
    g_a9og_ap.flags        = (prof == A9OG_SS_CODE_70_50_60P) ? A9OG_FLAG_ENABLE_70_SLOT : 0u;
    g_a9og_ap.session_id   = g_a9og_ap.session_id + 1u;
    if (g_a9og_ap.session_id == 0u) g_a9og_ap.session_id = 1u;
    __atomic_store_n(&g_a9og_ap.session_state, A9OG_SES_PREPARING, __ATOMIC_RELEASE);
    return 1;
}

int a9og_ap_on_cp_committed(void) {
    if (__atomic_load_n(&g_a9og_ap.session_state, __ATOMIC_ACQUIRE) != A9OG_SES_PREPARING) {
        return 0;
    }
    __atomic_store_n(&g_a9og_ap.session_state, A9OG_SES_READY, __ATOMIC_RELEASE);
    return 1;
}

int a9og_ap_on_rec_start(void) {
    uint8_t st = __atomic_load_n(&g_a9og_ap.session_state, __ATOMIC_ACQUIRE);
    if (st != A9OG_SES_READY && st != A9OG_SES_ACTIVE) return 0; /* file split stays ACTIVE */
    __atomic_store_n(&g_a9og_ap.session_state, A9OG_SES_ACTIVE, __ATOMIC_RELEASE);
    return 1;
}

/* RecStop (0x3370DE8) enters DRAINING only; MUST NOT restore CP/AV until flush ends. */
int a9og_ap_on_rec_stop(void) {
    if (__atomic_load_n(&g_a9og_ap.session_state, __ATOMIC_ACQUIRE) != A9OG_SES_ACTIVE) {
        return 0;
    }
    __atomic_store_n(&g_a9og_ap.session_state, A9OG_SES_DRAINING, __ATOMIC_RELEASE);
    return 1;
}

/* EnqueueExecEventAllMovieWriteFinished (0xDA690 / 0xCC3C8) allows restore. */
int a9og_ap_on_all_movie_write_finished(void) {
    uint8_t st = __atomic_load_n(&g_a9og_ap.session_state, __ATOMIC_ACQUIRE);
    if (st != A9OG_SES_DRAINING && st != A9OG_SES_READY && st != A9OG_SES_PREPARING) {
        return 0;
    }
    __atomic_store_n(&g_a9og_ap.session_state, A9OG_SES_RESTORING, __ATOMIC_RELEASE);
    return 1;
}

int a9og_ap_on_cp_restored(void) {
    if (__atomic_load_n(&g_a9og_ap.session_state, __ATOMIC_ACQUIRE) != A9OG_SES_RESTORING) {
        return 0;
    }
    g_a9og_ap.latched_mode = A9OG_MODE_OFF;
    uint8_t sel = __atomic_load_n(&g_a9og_ap.selected_mode, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_a9og_ap.session_state,
                     sel == A9OG_MODE_OFF ? A9OG_SES_OFF : A9OG_SES_ARMED,
                     __ATOMIC_RELEASE);
    return 1;
}

static void og_fill_base(a9og_rpc_req *out, uint8_t op) {
    og_ap_zero(out, sizeof(*out));
    out->msg_type   = 5u;
    out->op         = op;
    out->api_id     = A9OG_IPC_API_ID;
    out->magic      = A9OG_RPC_MAGIC;
    out->seq        = og_next_seq();
    out->boot_epoch = g_a9og_ap.cp_boot_epoch;
    out->proto_ver  = A9OG_RPC_PROTO_VER;
}

int a9og_ap_build_status(a9og_rpc_req *out) {
    if (!out) return 0;
    og_fill_base(out, A9OG_OP_STATUS);
    return 1;
}

int a9og_ap_build_prepare(a9og_rpc_req *out) {
    if (!out) return 0;
    if (__atomic_load_n(&g_a9og_ap.session_state, __ATOMIC_ACQUIRE) != A9OG_SES_PREPARING) {
        return 0;
    }
    og_fill_base(out, A9OG_OP_PREPARE);
    out->flags        = g_a9og_ap.flags;
    out->expected_gen = g_a9og_ap.cp_generation;
    out->session_id   = g_a9og_ap.session_id;
    out->mode         = g_a9og_ap.latched_mode;
    out->ss_profile   = g_a9og_ap.ss_profile;
    out->width        = (g_a9og_ap.latched_mode == A9OG_MODE_57K32) ? 5760u : 3840u;
    out->height       = (g_a9og_ap.latched_mode == A9OG_MODE_57K32) ? 3840u : 2560u;
    return 1;
}

int a9og_ap_build_commit(a9og_rpc_req *out) {
    if (!out) return 0;
    if (__atomic_load_n(&g_a9og_ap.session_state, __ATOMIC_ACQUIRE) != A9OG_SES_PREPARING) {
        return 0;
    }
    og_fill_base(out, A9OG_OP_COMMIT);
    out->flags        = g_a9og_ap.flags;
    out->expected_gen = g_a9og_ap.cp_generation;
    out->session_id   = g_a9og_ap.session_id;
    out->mode         = g_a9og_ap.latched_mode;
    out->ss_profile   = g_a9og_ap.ss_profile;
    out->width        = (g_a9og_ap.latched_mode == A9OG_MODE_57K32) ? 5760u : 3840u;
    out->height       = (g_a9og_ap.latched_mode == A9OG_MODE_57K32) ? 3840u : 2560u;
    return 1;
}

int a9og_ap_build_restore(a9og_rpc_req *out) {
    if (!out) return 0;
    og_fill_base(out, A9OG_OP_RESTORE);
    out->mode       = A9OG_MODE_OFF;
    out->ss_profile = A9OG_SS_CODE_6F_24P;
    return 1;
}

int a9og_ap_ingest_reply(const a9og_rpc_reply *rep) {
    if (!rep || rep->msg_type != 1u || rep->api_id != A9OG_IPC_API_ID ||
        rep->magic != A9OG_RPC_MAGIC) {
        return 0;
    }
    g_a9og_ap.cp_boot_epoch   = rep->boot_epoch;
    g_a9og_ap.cp_generation   = rep->generation;
    g_a9og_ap.cp_slot70_ready = rep->slot70_ready;
    return rep->status == A9OG_ST_OK ? 1 : 0;
}
