#include "ap_og_menu.h"

/* ============================================================================
 * Sony ILCE-9M3 (4.00) AP Movie Settings -> Record Setting OG Controller
 *
 * Adds 12 4:2:2-only OG-suffixed options (0x1439..0x1444) directly under Sony's
 * native Movie Settings -> Record Setting (Screen 0x00, Key 0x23, 10 4K leaves
 * 0x2D..0x3C) covering all 16 verified 4:2:2 10bit Format x Rate x Bitrate
 * tuples (including NTSC 24p) without mutating any stock 16:9 option, Backup ID,
 * or NVRAM entry.
 * ============================================================================ */

#ifdef A9OG_HOST_TEST
#define A9OG_RW_SEC
#else
#define A9OG_RW_SEC __attribute__((section(".clut_rw"), used))
extern uintptr_t a9clut_get_aslr_base(void);
extern void     *clut_dlsym(void *handle, const char *symbol);
extern void     *clut_dlopen(const char *filename, int flags);
extern int       clut_dlclose(void *handle);
extern int       clut_usleep(uint32_t usec);

#define OG_SYS_mkdirat  34L
#define OG_SYS_openat   56L
#define OG_SYS_close    57L
#define OG_SYS_read     63L
#define OG_SYS_write    64L
#define OG_SYS_fsync    82L
#define OG_AT_FDCWD    (-100L)
#define OG_O_RDONLY     0L
#define OG_O_WRONLY     1L
#define OG_O_CREAT      0100L
#define OG_O_TRUNC      01000L
#define OG_O_DIRECTORY  040000L

static inline long og_sc1(long n, long a0) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline long og_sc3(long n, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}
static inline long og_sc4(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
#endif

A9OG_RW_SEC
a9og_option_rec_t a9og_rec_options[A9OG_ALIAS_COUNT];

static a9og_ap_state_t g_a9og_ap;

static void og_zero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) *p++ = 0u;
}

#ifndef A9OG_HOST_TEST
static void og_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
}
#endif

static uint32_t og_next_seq(void) {
    uint32_t s = __atomic_add_fetch(&g_a9og_ap.seq, 1u, __ATOMIC_ACQ_REL);
    return s ? s : __atomic_add_fetch(&g_a9og_ap.seq, 1u, __ATOMIC_ACQ_REL);
}

static uint32_t og_next_session(void) {
    uint32_t s = __atomic_add_fetch(&g_a9og_ap.session_id, 1u, __ATOMIC_ACQ_REL);
    return s ? s : __atomic_add_fetch(&g_a9og_ap.session_id, 1u, __ATOMIC_ACQ_REL);
}

/* Populate the 12 0xB0-byte T2 option records from Sony's already-relocated
 * stock option records before Sony's T2 map insertion runs at boot. */
__attribute__((retain))
void a9og_ap_prepare_t2_records(void) {
#ifndef A9OG_HOST_TEST
    uintptr_t base = a9clut_get_aslr_base();
    for (uint32_t i = 0u; i < A9OG_ALIAS_COUNT; ++i) {
        const uint8_t *src = (const uint8_t *)(base + (uintptr_t)a9og_aliases[i].stock_opt_va);
        og_copy(&a9og_rec_options[i], src, sizeof(a9og_option_rec_t));
        a9og_rec_options[i].option_id = a9og_aliases[i].og_id;
        a9og_rec_options[i].label_id  = a9og_aliases[i].label_res_id;
    }
#else
    for (uint32_t i = 0u; i < A9OG_ALIAS_COUNT; ++i) {
        og_zero(&a9og_rec_options[i], sizeof(a9og_option_rec_t));
        a9og_rec_options[i].option_id = a9og_aliases[i].og_id;
        a9og_rec_options[i].label_id  = a9og_aliases[i].label_res_id;
    }
#endif
}

a9og_ap_state_t *a9og_ap_get_state(void) {
    return &g_a9og_ap;
}

/* Cross-checked runtime libmpr.so load-bias resolver (zero fixed addresses). */
#ifndef A9OG_HOST_TEST
static int og_resolve_mpr_base(void) {
    if (g_a9og_ap.mpr_bound && g_a9og_ap.mpr_base != 0u) return 1;
    void *p_set = clut_dlsym((void *)0, "_ZN3mpr16SetMovieRecParamERKNS_13movieRecParamE");
    void *p_vpc = clut_dlsym((void *)0, "_ZN3mpr16g_videoParamCombE");
    if (!p_set || !p_vpc) {
        /* Fallback when libmpr.so is loaded RTLD_LOCAL: RTLD_LAZY(1) | RTLD_NOLOAD(4) */
        void *h = clut_dlopen("libmpr.so", 5);
        if (!h) h = clut_dlopen("/usr/lib/libmpr.so", 5);
        if (h) {
            if (!p_set) p_set = clut_dlsym(h, "_ZN3mpr16SetMovieRecParamERKNS_13movieRecParamE");
            if (!p_vpc) p_vpc = clut_dlsym(h, "_ZN3mpr16g_videoParamCombE");
            (void)clut_dlclose(h);
        }
    }
    if (!p_set || !p_vpc) return 0;
    uintptr_t b1 = (uintptr_t)p_set - (uintptr_t)A9OG_MPR_SET_OFF;
    uintptr_t b2 = (uintptr_t)p_vpc - (uintptr_t)A9OG_MPR_VPC_OFF;
    if (b1 == 0u || b1 != b2 || (b1 & 0xFFFu) != 0u) return 0;
    const uint8_t *elf = (const uint8_t *)b1;
    if (elf[0] != 0x7Fu || elf[1] != 'E' || elf[2] != 'L' || elf[3] != 'F') return 0;
    /* Verify our patched libmpr.so hook0 branch before writing BSS seqlock! */
    uint32_t h0 = *(const volatile uint32_t *)(b1 + (uintptr_t)A9OG_MPR_HOOK0_OFF);
    if (h0 != A9OG_MPR_HOOK0_PATCH) return 0;
    g_a9og_ap.mpr_base  = b1;
    g_a9og_ap.mpr_bound = 1u;
    return 1;
}
#endif

__attribute__((weak))
int a9og_ap_mpr_write_ctrl(const a9og_tuple_entry_t *t, uint32_t enable, uint32_t session_id) {
#ifdef A9OG_HOST_TEST
    (void)t; (void)enable; (void)session_id;
    return 1;
#else
    if (!og_resolve_mpr_base()) return 0;
    volatile a9og_mpr_ctrl_t *ctrl =
        (volatile a9og_mpr_ctrl_t *)(g_a9og_ap.mpr_base + (uintptr_t)A9OG_MPR_CTRL_OFF);
    if (!enable || !t) {
        __atomic_store_n(&ctrl->seq, 0u, __ATOMIC_RELEASE);
        return 1;
    }
    uint32_t next_even = g_a9og_ap.mpr_seq + 2u;
    if (next_even == 0u) next_even = 2u;
    g_a9og_ap.mpr_seq = next_even;
    /* Odd seq = writer in progress (seqlock fence) */
    __atomic_store_n(&ctrl->seq, next_even - 1u, __ATOMIC_RELEASE);
    __asm__ volatile("dmb ishst" ::: "memory");
    ctrl->magic      = A9OG_RPC_MAGIC;
    ctrl->vpc        = t->mpr_vpc;
    ctrl->quality    = t->mpr_quality;
    ctrl->frame      = t->mpr_frame;
    ctrl->og_height  = 2560u;
    ctrl->og_width   = 3840u;
    ctrl->session_id = session_id;
    __asm__ volatile("dmb ishst" ::: "memory");
    /* Even nonzero seq = atomically published */
    __atomic_store_n(&ctrl->seq, next_even, __ATOMIC_RELEASE);
    return 1;
#endif
}

static uint32_t og_persist_checksum(const a9og_persist_t *rec) {
    const uint8_t *p = (const uint8_t *)rec;
    uint32_t h = 2166136261u;
    for (size_t i = 0u; i < offsetof(a9og_persist_t, checksum); ++i) {
        h ^= (uint32_t)p[i];
        h *= 16777619u;
    }
    return h;
}

__attribute__((weak))
int a9og_ap_persist_save(const a9og_persist_t *rec) {
#ifdef A9OG_HOST_TEST
    (void)rec;
    return 1;
#else
    if (!rec) return 0;
    long mrc = og_sc3(OG_SYS_mkdirat, OG_AT_FDCWD, (long)A9OG_PERSIST_DIR, 0755L);
    if (mrc < 0 && mrc != -17L) return 0;
    long fd = og_sc4(OG_SYS_openat, OG_AT_FDCWD, (long)A9OG_PERSIST_PATH,
                     OG_O_WRONLY | OG_O_CREAT | OG_O_TRUNC, 0644L);
    if (fd < 0) return 0;
    long wr = og_sc3(OG_SYS_write, fd, (long)rec, (long)sizeof(*rec));
    long sy = og_sc1(OG_SYS_fsync, fd);
    (void)og_sc1(OG_SYS_close, fd);
    long dfd = og_sc4(OG_SYS_openat, OG_AT_FDCWD, (long)A9OG_PERSIST_DIR,
                      OG_O_RDONLY | OG_O_DIRECTORY, 0L);
    if (dfd >= 0) {
        (void)og_sc1(OG_SYS_fsync, dfd);
        (void)og_sc1(OG_SYS_close, dfd);
    }
    return (wr == (long)sizeof(*rec) && sy == 0L) ? 1 : 0;
#endif
}

__attribute__((weak))
int a9og_ap_persist_load(a9og_persist_t *out) {
#ifdef A9OG_HOST_TEST
    (void)out;
    return 0;
#else
    if (!out) return 0;
    long fd = og_sc4(OG_SYS_openat, OG_AT_FDCWD, (long)A9OG_PERSIST_PATH, OG_O_RDONLY, 0L);
    if (fd < 0) return 0;
    long rd = og_sc3(OG_SYS_read, fd, (long)out, (long)sizeof(*out));
    (void)og_sc1(OG_SYS_close, fd);
    return (rd == (long)sizeof(*out)) ? 1 : 0;
#endif
}

static void og_persist_write_state(const a9og_tuple_entry_t *t, uint32_t tidx, uint32_t enable) {
    a9og_persist_t rec;
    og_zero(&rec, sizeof(rec));
    rec.magic      = A9OG_PERSIST_MAGIC;
    rec.version    = A9OG_PERSIST_VERSION;
    rec.og_enabled = enable ? 1u : 0u;
    if (enable && t) {
        rec.leaf_key   = t->leaf_key;
        rec.og_id      = t->og_id;
        rec.stock_id   = t->source_id;
        rec.cp_drive   = t->cp_drive;
        rec.file_fmt   = t->file_fmt;
        rec.raw_frame  = t->raw_frame;
        rec.pal        = t->pal;
        rec.ss_profile = t->ss_profile;
        rec.tuple_idx  = tidx;
    }
    rec.checksum = og_persist_checksum(&rec);
    (void)a9og_ap_persist_save(&rec);
}

__attribute__((weak))
void a9og_ap_sample_env(a9og_live_env_t *out) {
    if (!out) return;
    og_zero(out, sizeof(*out));
#ifndef A9OG_HOST_TEST
    typedef uint32_t (*r32_fn)(void);
    typedef const volatile uint32_t *(*p32_fn)(void);
    uintptr_t base = a9clut_get_aslr_base();

    /* File Format via Sony's exact model pointer + 0xC sentinel fallback (same as 0x01C9B540) */
    uint32_t fmt = *((p32_fn)(base + 0x0284FEF4u))();
    if (fmt == 0xCu) fmt = *((p32_fn)(base + 0x0284FF08u))();
    out->file_fmt = fmt;

    /* Per-format Frame Rate via Sony's exact model pointers + sentinel 8 fallback
     * (HS 4K: 0x0284FF6C/80, S 4K: 0x0284FF94/A8, S-I 4K: 0x0284FFE4/F8). */
    uint32_t fr = 0xFFu;
    if (fmt == 6u) {
        fr = *((p32_fn)(base + 0x0284FF6Cu))();
        if (fr == 8u) fr = *((p32_fn)(base + 0x0284FF80u))();
    } else if (fmt == 7u) {
        fr = *((p32_fn)(base + 0x0284FF94u))();
        if (fr == 8u) fr = *((p32_fn)(base + 0x0284FFA8u))();
    } else if (fmt == 9u) {
        fr = *((p32_fn)(base + 0x0284FFE4u))();
        if (fr == 8u) fr = *((p32_fn)(base + 0x0284FFF8u))();
    }
    if (fr == 8u) fr = 0u; /* Sony leaf 0x38 treats sentinel 8 as 59.94p */
    out->frame_rate = fr;

    out->ntsc_pal     = ((r32_fn)(base + 0x0278D1B0u))();
    out->apsc_setting = ((r32_fn)(base + 0x02778524u))();
    out->imager_size  = ((r32_fn)(base + 0x0276B8E4u))();
    out->movie_is     = ((r32_fn)(base + 0x02779D18u))();
    out->proxy_rec    = ((r32_fn)(base + 0x02778470u))();
#endif
}

void a9og_ap_init(void) {
    uint32_t keep_seq = g_a9og_ap.seq;
    uintptr_t keep_mpr = g_a9og_ap.mpr_base;
    uint8_t keep_bound = g_a9og_ap.mpr_bound;
    uint32_t keep_mseq = g_a9og_ap.mpr_seq;
    og_zero(&g_a9og_ap, sizeof(g_a9og_ap));
    g_a9og_ap.initialized     = 1u;
    g_a9og_ap.seq             = keep_seq;
    g_a9og_ap.cp_boot_epoch   = 1u;
    g_a9og_ap.cp_slot70_ready = 1u;
    g_a9og_ap.mpr_base        = keep_mpr;
    g_a9og_ap.mpr_bound       = keep_bound;
    g_a9og_ap.mpr_seq         = keep_mseq;
    g_a9og_ap.restore_pending = 1u; /* deferred restore on worker / first UI query */
    if (keep_bound && keep_mpr != 0u) {
        (void)a9og_ap_mpr_write_ctrl(NULL, 0u, 0u);
    }
}

/* Called on power-off / standby quiesce: reset volatile RAM + libmpr without
 * touching /setting/clut/og_state.bin so the OG selection survives power cycles. */
void a9og_ap_quiesce(void) {
    if (g_a9og_ap.mpr_bound && g_a9og_ap.mpr_base != 0u) {
        (void)a9og_ap_mpr_write_ctrl(NULL, 0u, 0u);
    }
    g_a9og_ap.og_enabled      = 0u;
    g_a9og_ap.active_leaf     = 0u;
    g_a9og_ap.active_stock_id = 0u;
    g_a9og_ap.active_og_id    = 0u;
    g_a9og_ap.active_drive    = 0u;
    g_a9og_ap.in_og_tx        = 0u;
    g_a9og_ap.restore_pending = 1u;
}

int a9og_is_target_leaf(uint32_t key) {
    return key == 0x2Du || key == 0x2Eu ||
           key == 0x30u || key == 0x31u || key == 0x32u ||
           (key >= 0x38u && key <= 0x3Cu);
}

const a9og_alias_entry_t *a9og_find_alias_by_og(uint32_t og_id) {
    if (og_id < A9OG_OPT_FIRST || og_id > A9OG_OPT_LAST) return NULL;
    for (uint32_t i = 0u; i < A9OG_ALIAS_COUNT; ++i) {
        if (a9og_aliases[i].og_id == og_id) return &a9og_aliases[i];
    }
    return NULL;
}

const a9og_alias_entry_t *a9og_find_alias_by_source(uint32_t leaf_key, uint32_t src_id) {
    for (uint32_t i = 0u; i < A9OG_ALIAS_COUNT; ++i) {
        if (a9og_aliases[i].leaf_key == leaf_key && a9og_aliases[i].source_id == src_id) {
            return &a9og_aliases[i];
        }
    }
    return NULL;
}

static const a9og_alias_entry_t *og_find_alias_by_stock_opt(uint32_t src_id) {
    for (uint32_t i = 0u; i < A9OG_ALIAS_COUNT; ++i) {
        if (a9og_aliases[i].source_id == src_id) return &a9og_aliases[i];
    }
    return NULL;
}

/* Camera eligibility check for 4K 3:2 Open Gate:
 *   - File Format in {6 (HS 4K), 7 (S 4K), 9 (S-I 4K)}
 *   - Frame Rate matches NTSC (0/2/4) or PAL (1/3)
 *   - Full Frame (imager_size == 0 && apsc_setting != 0 [On])
 *   - Movie SteadyShot Standard (3) or Off (4) (excludes Active=2 / DynActive=1)
 *   - Proxy Recording Off (proxy_rec != 0 [On]) */
int a9og_env_eligible(const a9og_live_env_t *env) {
    if (!env) return 0;
    if (env->file_fmt != 6u && env->file_fmt != 7u && env->file_fmt != 9u) return 0;
    if (env->ntsc_pal > 1u) return 0;
    if (env->ntsc_pal == 0u) {
        if (env->frame_rate != 0u && env->frame_rate != 2u && env->frame_rate != 4u) return 0;
    } else {
        if (env->frame_rate != 1u && env->frame_rate != 3u) return 0;
    }
    if (env->apsc_setting == 0u || env->imager_size != 0u) return 0;
    if (env->movie_is != 3u && env->movie_is != 4u) return 0;
    if (env->proxy_rec == 0u) return 0;
    return 1;
}

int a9og_find_tuple(const a9og_live_env_t *env, uint32_t og_id) {
    if (!a9og_env_eligible(env)) return -1;
    for (uint32_t i = 0u; i < A9OG_TUPLE_COUNT; ++i) {
        const a9og_tuple_entry_t *t = &a9og_tuples[i];
        if (t->og_id == og_id &&
            t->file_fmt == env->file_fmt &&
            t->raw_frame == env->frame_rate &&
            t->pal == env->ntsc_pal) {
            return (int)i;
        }
    }
    return -1;
}

static int og_send_cp_config(uint8_t mode, uint16_t drive, uint8_t ss_prof, uint32_t session_id) {
    a9og_rpc_req req;
    a9og_rpc_reply rep;
    og_zero(&req, sizeof(req));
    og_zero(&rep, sizeof(rep));
    req.msg_type     = 5u;
    req.op           = A9OG_OP_SET_CONFIG;
    req.api_id       = A9OG_IPC_API_ID;
    req.magic        = A9OG_RPC_MAGIC;
    req.seq          = og_next_seq();
    req.boot_epoch   = 0u; /* accept current CP epoch seamlessly across standby */
    req.flags        = mode ? drive : 0u;
    req.expected_gen = 0u;
    req.session_id   = mode ? session_id : 0u;
    req.width        = 3840u;
    req.height       = mode ? 2560u : 2160u;
    req.mode         = mode;
    req.ss_profile   = ss_prof;
    req.proto_ver    = A9OG_RPC_PROTO_VER_V2;
    if (a9og_ap_rpc_send_sync(&req, &rep) != A9OG_ST_OK) return 0;
    g_a9og_ap.cp_boot_epoch   = rep.boot_epoch;
    g_a9og_ap.cp_generation   = rep.generation;
    g_a9og_ap.cp_slot70_ready = rep.slot70_ready;
    return 1;
}

static void og_disarm_all(int save_persist) {
    (void)a9og_ap_mpr_write_ctrl(NULL, 0u, 0u);
    (void)og_send_cp_config(A9OG_MODE_OFF, 0u, A9OG_SS_CODE_6F_24P, 0u);
    g_a9og_ap.og_enabled      = 0u;
    g_a9og_ap.active_leaf     = 0u;
    g_a9og_ap.active_stock_id = 0u;
    g_a9og_ap.active_og_id    = 0u;
    g_a9og_ap.active_drive    = 0u;
    g_a9og_ap.restore_pending = 0u;
    if (save_persist) {
        og_persist_write_state(NULL, 0u, 0u);
    }
}

void a9og_ap_revalidate_or_disarm(void) {
    if (!g_a9og_ap.og_enabled) return;
    a9og_live_env_t env;
    a9og_ap_sample_env(&env);
    int tidx = a9og_find_tuple(&env, g_a9og_ap.active_og_id);
    if (tidx < 0 || (uint32_t)tidx != g_a9og_ap.active_tuple_idx) {
        og_disarm_all(1);
    }
}

/* Restores durable /setting/clut/og_state.bin after cold boot or power-on resume.
 * When trigger_reconfig != 0 (worker thread), also invokes Sony's RecordSetting_cb88
 * inside in_og_tx so direct-to-Movie boot/resume snaps cleanly into 3:2 Open Gate. */
__attribute__((retain))
void a9og_ap_restore_saved(int trigger_reconfig) {
    if (!__atomic_load_n(&g_a9og_ap.restore_pending, __ATOMIC_ACQUIRE)) return;
    if (__atomic_load_n(&g_a9og_ap.og_enabled, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&g_a9og_ap.restore_pending, 0u, __ATOMIC_RELEASE);
        return;
    }
    uint8_t exp = 0u;
    if (!__atomic_compare_exchange_n(&g_a9og_ap.restoring, &exp, 1u, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        return;
    }

    a9og_persist_t rec;
    og_zero(&rec, sizeof(rec));
    if (!a9og_ap_persist_load(&rec) ||
        rec.magic != A9OG_PERSIST_MAGIC ||
        rec.version != A9OG_PERSIST_VERSION ||
        rec.checksum != og_persist_checksum(&rec) ||
        rec.og_enabled == 0u ||
        rec.tuple_idx >= A9OG_TUPLE_COUNT) {
        __atomic_store_n(&g_a9og_ap.restore_pending, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_a9og_ap.restoring, 0u, __ATOMIC_RELEASE);
        return;
    }

    a9og_live_env_t env;
    a9og_ap_sample_env(&env);
    int tidx = a9og_find_tuple(&env, rec.og_id);
    if (tidx < 0 ||
        a9og_tuples[tidx].leaf_key != rec.leaf_key ||
        a9og_tuples[tidx].source_id != rec.stock_id) {
        og_persist_write_state(NULL, 0u, 0u);
        __atomic_store_n(&g_a9og_ap.restore_pending, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_a9og_ap.restoring, 0u, __ATOMIC_RELEASE);
        return;
    }

    const a9og_tuple_entry_t *t = &a9og_tuples[tidx];
    uint32_t ses = og_next_session();
    if (!a9og_ap_mpr_write_ctrl(t, 1u, ses)) {
        g_a9og_ap.last_err = 2u;
        __atomic_store_n(&g_a9og_ap.restoring, 0u, __ATOMIC_RELEASE);
        return; /* keep restore_pending = 1 for next retry */
    }

    int cp_ok = 0;
    unsigned max_tries = trigger_reconfig ? 4u : 1u;
    for (unsigned attempt = 0u; attempt < max_tries; ++attempt) {
        if (og_send_cp_config(A9OG_MODE_4K32, t->cp_drive, t->ss_profile, ses)) {
            cp_ok = 1;
            break;
        }
#ifndef A9OG_HOST_TEST
        if (attempt + 1u < max_tries) {
            (void)clut_usleep(150000u);
        }
#endif
    }
    if (!cp_ok) {
        (void)a9og_ap_mpr_write_ctrl(NULL, 0u, 0u);
        g_a9og_ap.last_err = 3u;
        __atomic_store_n(&g_a9og_ap.restoring, 0u, __ATOMIC_RELEASE);
        return; /* keep restore_pending = 1 so menu/next wake retries cleanly */
    }

    g_a9og_ap.og_enabled       = 1u;
    g_a9og_ap.active_leaf      = t->leaf_key;
    g_a9og_ap.active_stock_id  = t->source_id;
    g_a9og_ap.active_og_id     = t->og_id;
    g_a9og_ap.active_drive     = t->cp_drive;
    g_a9og_ap.active_tuple_idx = (uint8_t)tidx;
    g_a9og_ap.last_err         = 0u;
    __atomic_store_n(&g_a9og_ap.restore_pending, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_a9og_ap.restoring, 0u, __ATOMIC_RELEASE);

    if (trigger_reconfig) {
        g_a9og_ap.in_og_tx = 1u;
        a9og_orig_cb88(t->source_id);
        g_a9og_ap.in_og_tx = 0u;
    }
}

/* ---------- Hook 1: list(util, key, ids, capacity) @ 0x01C9274C ---------- */
__attribute__((retain))
uint32_t a9og_hook_list(void *util, uint32_t key, uint32_t *ids, int32_t capacity) {
    if (a9og_is_target_leaf(key) && g_a9og_ap.restore_pending) {
        a9og_ap_restore_saved(0);
    }
    uint32_t n = a9og_orig_list(util, key, ids, capacity);
    if (!ids || capacity <= 0 || n == 0u || !a9og_is_target_leaf(key)) return n;

    a9og_live_env_t env;
    a9og_ap_sample_env(&env);
    if (!a9og_env_eligible(&env)) return n;

    /* Count eligible OG aliases for returned stock entries */
    uint32_t extra = 0u;
    for (uint32_t i = 0u; i < n; ++i) {
        const a9og_alias_entry_t *al = a9og_find_alias_by_source(key, ids[i]);
        if (al && a9og_find_tuple(&env, al->og_id) >= 0) {
            extra++;
        }
    }
    if (extra == 0u || n + extra > (uint32_t)capacity) return n;

    /* Interleave backwards in-place: [stock_i, og_i] preserving stock order */
    uint32_t dst = n + extra;
    for (uint32_t i = n; i > 0u; --i) {
        uint32_t sid = ids[i - 1u];
        const a9og_alias_entry_t *al = a9og_find_alias_by_source(key, sid);
        if (al && a9og_find_tuple(&env, al->og_id) >= 0) {
            ids[--dst] = al->og_id;
        }
        ids[--dst] = sid;
    }
    return n + extra;
}

static void og_arm_alias(const a9og_alias_entry_t *og_al) {
    a9og_live_env_t env;
    a9og_ap_sample_env(&env);
    int tidx = a9og_find_tuple(&env, og_al->og_id);
    if (tidx < 0) {
        g_a9og_ap.last_err = 1u;
        og_disarm_all(1);
        return;
    }
    /* Idempotent when a screen invokes both select_by_id and commit_by_id for the same OG click */
    if (g_a9og_ap.og_enabled && g_a9og_ap.active_og_id == og_al->og_id &&
        g_a9og_ap.active_tuple_idx == (uint8_t)tidx) {
        g_a9og_ap.last_err = 0u;
        return;
    }
    const a9og_tuple_entry_t *t = &a9og_tuples[tidx];
    uint32_t ses = og_next_session();
    if (!a9og_ap_mpr_write_ctrl(t, 1u, ses)) {
        g_a9og_ap.last_err = 2u;
        og_disarm_all(0);
        return;
    }
    if (!og_send_cp_config(A9OG_MODE_4K32, t->cp_drive, t->ss_profile, ses)) {
        g_a9og_ap.last_err = 3u;
        og_disarm_all(0);
        return;
    }
    g_a9og_ap.og_enabled       = 1u;
    g_a9og_ap.active_leaf      = t->leaf_key;
    g_a9og_ap.active_stock_id  = t->source_id;
    g_a9og_ap.active_og_id     = t->og_id;
    g_a9og_ap.active_drive     = t->cp_drive;
    g_a9og_ap.active_tuple_idx = (uint8_t)tidx;
    g_a9og_ap.last_err         = 0u;
    g_a9og_ap.restore_pending  = 0u;
    og_persist_write_state(t, (uint32_t)tidx, 1u);
}

/* ---------- Hook 2a: select_by_id(util, option_id) @ 0x01C9C47C (vt+0x38) ---------- */
__attribute__((retain))
void a9og_hook_select_by_id(void *util, uint32_t option_id) {
    if (g_a9og_ap.in_og_tx) {
        const a9og_alias_entry_t *og_al = a9og_find_alias_by_og(option_id);
        a9og_orig_select_by_id(util, og_al ? og_al->source_id : option_id);
        return;
    }
    const a9og_alias_entry_t *og_al = a9og_find_alias_by_og(option_id);
    if (og_al) {
        og_arm_alias(og_al);
        g_a9og_ap.in_og_tx = 1u;
        a9og_orig_select_by_id(util, og_al->source_id);
        g_a9og_ap.in_og_tx = 0u;
        return;
    }
    if (og_find_alias_by_stock_opt(option_id) != NULL) {
        if (g_a9og_ap.og_enabled) {
            og_disarm_all(1);
        }
        g_a9og_ap.in_og_tx = 1u;
        a9og_orig_select_by_id(util, option_id);
        g_a9og_ap.in_og_tx = 0u;
        return;
    }
    a9og_orig_select_by_id(util, option_id);
    if (g_a9og_ap.og_enabled) {
        a9og_ap_revalidate_or_disarm();
    }
}

/* ---------- Hook 2b: commit_by_id(util, option_id) @ 0x01C9C578 (vt+0x58) ----------
 * Primary Sony UI click dispatcher (130 callers). All Record Setting leaves have
 * has90 == 0, so this dispatches directly to cb88 (0x01D4F634) bypassing 0x01C9C47C! */
__attribute__((retain))
void a9og_hook_commit_by_id(void *util, uint32_t option_id) {
    if (g_a9og_ap.in_og_tx) {
        const a9og_alias_entry_t *og_al = a9og_find_alias_by_og(option_id);
        a9og_orig_commit_by_id(util, og_al ? og_al->source_id : option_id);
        return;
    }
    const a9og_alias_entry_t *og_al = a9og_find_alias_by_og(option_id);
    if (og_al) {
        og_arm_alias(og_al);
        g_a9og_ap.in_og_tx = 1u;
        a9og_orig_commit_by_id(util, og_al->source_id);
        g_a9og_ap.in_og_tx = 0u;
        return;
    }
    if (og_find_alias_by_stock_opt(option_id) != NULL) {
        if (g_a9og_ap.og_enabled) {
            og_disarm_all(1);
        }
        g_a9og_ap.in_og_tx = 1u;
        a9og_orig_commit_by_id(util, option_id);
        g_a9og_ap.in_og_tx = 0u;
        return;
    }
    a9og_orig_commit_by_id(util, option_id);
    if (g_a9og_ap.og_enabled) {
        a9og_ap_revalidate_or_disarm();
    }
}

/* ---------- Hook 2c: opt2raw(util, option_id) @ 0x01C9C3B0 (vt+0x20) ---------- */
__attribute__((retain))
uint32_t a9og_hook_opt2raw(void *util, uint32_t option_id) {
    const a9og_alias_entry_t *og_al = a9og_find_alias_by_og(option_id);
    return a9og_orig_opt2raw(util, og_al ? og_al->source_id : option_id);
}

/* ---------- Hook 3: selected_option(util, key) @ 0x01C895C4 ---------- */
__attribute__((retain))
uint32_t a9og_hook_selected_option(void *util, uint32_t key) {
    if (a9og_is_target_leaf(key) && g_a9og_ap.restore_pending) {
        a9og_ap_restore_saved(0);
    }
    uint32_t stock_id = a9og_orig_selected_option(util, key);
    if (!g_a9og_ap.og_enabled || key != g_a9og_ap.active_leaf ||
        stock_id != g_a9og_ap.active_stock_id) {
        return stock_id;
    }
    a9og_live_env_t env;
    a9og_ap_sample_env(&env);
    int tidx = a9og_find_tuple(&env, g_a9og_ap.active_og_id);
    if (tidx < 0 || (uint32_t)tidx != g_a9og_ap.active_tuple_idx) {
        return stock_id;
    }
    return g_a9og_ap.active_og_id;
}

/* ---------- Hook 4: raw_only(util, key, raw_val) @ 0x01C928AC ---------- */
__attribute__((retain))
void a9og_hook_raw_only(void *util, uint32_t key, uint32_t raw_val) {
    if (!g_a9og_ap.in_og_tx && g_a9og_ap.og_enabled && key == g_a9og_ap.active_leaf) {
        og_disarm_all(1);
    }
    a9og_orig_raw_only(util, key, raw_val);
}

/* ---------- Hook 5: RecordSetting_cb88(option_id) @ 0x01D4F634 ----------
 * Fires ONLY for Record Setting leaves (0x2B..0x47). Outside in_og_tx, any stock
 * option (including 4:2:0 or HD/120p options!) disarms OG cleanly before stock runs. */
__attribute__((retain))
void a9og_hook_cb88(uint32_t option_id) {
    const a9og_alias_entry_t *og_al = a9og_find_alias_by_og(option_id);
    if (!g_a9og_ap.in_og_tx) {
        if (og_al) {
            og_arm_alias(og_al);
            g_a9og_ap.in_og_tx = 1u;
            a9og_orig_cb88(og_al->source_id);
            g_a9og_ap.in_og_tx = 0u;
            return;
        }
        if (g_a9og_ap.og_enabled) {
            og_disarm_all(1);
        }
    }
    a9og_orig_cb88(og_al ? og_al->source_id : option_id);
}

static uint32_t og_si_leaf_for_rate(uint32_t frame_rate) {
    switch (frame_rate) {
    case 0u: return 0x38u; /* NTSC 59.94p 600M */
    case 1u: return 0x39u; /* PAL  50p    500M */
    case 2u: return 0x3Au; /* NTSC 29.97p 300M */
    case 3u: return 0x3Bu; /* PAL  25p    250M */
    case 4u: return 0x3Cu; /* NTSC 24p    240M */
    default: return 0u;
    }
}

/* ---------- Hook 6: is_leaf_prohibited(util, key) @ 0x01C92504 (vt+0x228) ----------
 * Stock XAVC S-I 4K leaves (0x38..0x3C) only have a single bitrate, so Sony marks
 * them prohibited (graying out Movie Settings -> Record Setting). Un-gray strictly
 * when File Format == XAVC S-I 4K, OG environment is eligible, and the stock leaf
 * exposes its 4:2:2 option so the user can choose between stock 16:9 and OG 3:2. */
__attribute__((retain))
uint32_t a9og_hook_is_leaf_prohibited(void *util, uint32_t key) {
    if ((key == 0x23u || a9og_is_target_leaf(key)) && g_a9og_ap.restore_pending) {
        a9og_ap_restore_saved(0);
    }
    uint32_t prohib = a9og_orig_is_leaf_prohibited(util, key);
    if (!prohib) return 0u;
    if ((key >= 0x38u && key <= 0x3Cu) || key == 0x23u) {
        a9og_live_env_t env;
        a9og_ap_sample_env(&env);
        if (env.file_fmt == 9u && a9og_env_eligible(&env)) {
            uint32_t leaf = (key == 0x23u) ? og_si_leaf_for_rate(env.frame_rate) : key;
            if (leaf >= 0x38u && leaf <= 0x3Cu) {
                uint32_t ids[4];
                uint32_t n = a9og_orig_list(util, leaf, ids, 4);
                for (uint32_t i = 0u; i < n; ++i) {
                    const a9og_alias_entry_t *al = a9og_find_alias_by_source(leaf, ids[i]);
                    if (al && a9og_find_tuple(&env, al->og_id) >= 0) {
                        return 0u;
                    }
                }
            }
        }
    }
    return prohib;
}

/* ---------- Hook 7: is_opt_prohibited(util, option_id) @ 0x01C925B8 (vt+0x230) ----------
 * Normalizes OG option IDs (0x1439..0x1444) to their stock source_id before calling
 * stock vt+0x230 (which indexes [0x54955b8] by option_id * 0x18), and keeps both the
 * stock XAVC S-I 4K 4:2:2 option (0xF1..0xF9) and its OG alias (0x1440..0x1444)
 * selectable inside the un-grayed Record Setting submenu. */
__attribute__((retain))
uint32_t a9og_hook_is_opt_prohibited(void *util, uint32_t option_id) {
    const a9og_alias_entry_t *og_al = a9og_find_alias_by_og(option_id);
    uint32_t query_id = og_al ? og_al->source_id : option_id;
    uint32_t prohib = a9og_orig_is_opt_prohibited(util, query_id);
    if (!prohib) return 0u;
    const a9og_alias_entry_t *al = og_al ? og_al : og_find_alias_by_stock_opt(option_id);
    if (al && al->leaf_key >= 0x38u && al->leaf_key <= 0x3Cu) {
        a9og_live_env_t env;
        a9og_ap_sample_env(&env);
        if (env.file_fmt == 9u && a9og_find_tuple(&env, al->og_id) >= 0) {
            return 0u;
        }
    }
    return prohib;
}
