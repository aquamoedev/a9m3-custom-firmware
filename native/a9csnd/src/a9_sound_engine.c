#include "a9csnd.h"
#include <string.h>

/* Direct Linux AArch64 syscalls for reading stock avsystemsound .bin files
 * and mapping /dev/mem to write DMA f0 buffers to CP. */
#define SYS_openat 56L
#define SYS_close  57L
#define SYS_read   63L
#define SYS_munmap 215L
#define SYS_mmap   222L
#define AT_FDCWD   (-100L)
#define O_RDONLY   0
#define O_RDWR     2
#define O_SYNC     0x101000
#define PROT_READ  1
#define PROT_WRITE 2
#define MAP_SHARED 1

static inline long sc1(long n, long a0) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline long sc2(long n, long a0, long a1) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
    return x0;
}
static inline long sc3(long n, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}
static inline long sc4(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
static inline long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}

typedef struct {
    uint32_t type;
    uint32_t remote;
} a9_alloc_req_t;

typedef struct {
    uint32_t type;
    uint32_t handle;
    uint64_t address;
    uint32_t size;
    uint32_t rsv0;
    uint32_t status;      /* +0x18: 0 = OK (written by 0x3346ed4) */
    uint32_t rsv2;
} a9_alloc_t;

typedef struct {
    uint32_t ap_handle;
    uint32_t ap_offset;
    uint32_t cp_handle;
    uint32_t cp_offset;
    uint32_t length;
} a9_xfer_t;

typedef struct {
    uint32_t enable;      /* +0x00 */
    uint32_t kind;        /* +0x04 */
    uint64_t address;     /* +0x08 */
    uint64_t length;      /* +0x10 (64-bit in 0x32e8540!) */
    uint32_t priority;    /* +0x18 */
    uint32_t format;      /* +0x1c */
    uint32_t continuous;  /* +0x20 */
    uint32_t loop;        /* +0x24 */
    uint32_t first_only;  /* +0x28 */
    uint32_t rsv0;        /* +0x2c */
} a9_reg_t;

typedef struct {
    uint32_t kind;
    uint32_t count;
    uint8_t enable;
    uint8_t pad[3];
} a9_play_t;

extern void csnd_snd_allocate(const a9_alloc_req_t *req, a9_alloc_t *out);
extern void csnd_snd_release(const uint32_t *handle, uint32_t *status_out);
extern void csnd_snd_transfer(const a9_xfer_t *args, uint32_t *status_out);
extern void csnd_snd_register(const a9_reg_t *reg, uint32_t *status_out);
extern void csnd_snd_play_ctl(const a9_play_t *ctl, uint32_t *status_out);
extern void csnd_orig_snd_init_worker(void *self);
extern void csnd_orig_sequence_power_on(void *self);
extern void csnd_orig_sequence_set_audio(void *self);

/* Stock A9M3 shutter sound resources from /usr/share/avsystemsound/beeplist.txt
 * Note: KindID 11/12 in beeplist.txt are hex (0x11=17 60fps, 0x12=18 120fps). */
typedef struct {
    uint32_t kind;
    uint32_t priority;
    uint32_t continuous;
    uint32_t loop;
    uint32_t first_only;
    const char *stock_path;
} a9_kind_plan_t;

/* Stock A9M3 shutter sound resources (<= 20fps ONLY; leave 30/60/120fps KindID 9/17/18 stock). */
static const a9_kind_plan_t kind_plans[5] = {
    {  3u, 6u, 0u, 0u,     0u,     "/usr/share/avsystemsound/Dslr_Emnt_High_10FPS_Kasha.bin" },
    {  1u, 6u, 0u, 0u,     0u,     "/usr/share/avsystemsound/Dslr_Emnt_High_Shutter_Ka.bin" },
    {  2u, 6u, 0u, 0u,     0u,     "/usr/share/avsystemsound/Dslr_Emnt_High_Shutter_Sha.bin" },
    {  7u, 6u, 0u, 0u,     0u,     "/usr/share/avsystemsound/Dslr_Emnt_High_Shutter_Burst.bin" },
    {  8u, 6u, 1u, 0x4e0u, 0x720u, "/usr/share/avsystemsound/20fps_KaSha.bin" },
};
#define NUM_KINDS 5u

/* Magic kinds handled by our cpapp-b.bin hook at 0x2b7048:
 *   0xFE: silently load kind=3 into CP DSP & enable custom capture playback
 *   0xFD: disable custom capture playback & revert to stock PIN sounds */
#define A9_CP_MAGIC_ENABLE_LOAD  0xFEu
#define A9_CP_MAGIC_DISABLE      0xFDu

static uint8_t engine_payload[A9_CSND_HOOK_PAYLOAD_BYTES];
static a9_alloc_t shared_cp;
static uint32_t shared_cp_valid;
static uint32_t boot_initialized;
static uint32_t preview_active;
static uint32_t custom_registered_mask;
static uint32_t engine_lock;

static inline void lock_enter(void) {
    uint32_t exp;
    do { exp = 0; } while (!__atomic_compare_exchange_n(&engine_lock, &exp, 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED));
}
static inline void lock_leave(void) {
    __atomic_store_n(&engine_lock, 0u, __ATOMIC_RELEASE);
}

static int read_stock_file(const char *path, uint8_t *buf, uint32_t cap, uint32_t *out_len) {
    long fd = sc4(SYS_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
    uint32_t got = 0;
    if (fd < 0) return -1;
    while (got < cap) {
        long r = sc3(SYS_read, fd, (long)(buf + got), (long)(cap - got));
        if (r < 0) { sc1(SYS_close, fd); return -1; }
        if (r == 0) break;
        got += (uint32_t)r;
    }
    sc1(SYS_close, fd);
    if (got == 0 || (got & 31u) != 0) return -1;
    *out_len = got;
    return 0;
}

static int alloc_valid(const a9_alloc_t *a, uint32_t want_len) {
    return a && a->status == 0u && a->type == 0x70817u &&
           a->handle != 0xffffffffu && a->address != 0ULL && a->size >= want_len;
}

static int xfer_to_cp(const uint8_t *src, uint32_t len, a9_alloc_t *cp, uint32_t *cp_valid) {
    a9_alloc_req_t ap_req = { 0x70817u, 0u };
    a9_alloc_req_t cp_req = { 0x70817u, 1u };
    a9_alloc_t ap;
    long fd;
    uintptr_t page_base, page_off, map_len;
    long mapped;
    a9_xfer_t xf;
    uint32_t st = 0xffffffffu, rel_st = 0xffffffffu;
    volatile uint8_t *dst;
    uint32_t i;

    if (!src || len == 0 || len > A9_CSND_HOOK_PAYLOAD_BYTES) return SS_INVALID;
    memset(&ap, 0, sizeof(ap));
    ap.status = 0xffffffffu;
    csnd_snd_allocate(&ap_req, &ap);
    if (!alloc_valid(&ap, len)) {
        if (ap.status == 0u && ap.handle != 0xffffffffu) csnd_snd_release(&ap.handle, &rel_st);
        return SS_STORAGE;
    }

    if (!*cp_valid) {
        memset(cp, 0, sizeof(*cp));
        cp->status = 0xffffffffu;
        csnd_snd_allocate(&cp_req, cp);
        if (!alloc_valid(cp, A9_CSND_HOOK_PAYLOAD_BYTES)) {
            if (cp->status == 0u && cp->handle != 0xffffffffu) csnd_snd_release(&cp->handle, &rel_st);
            csnd_snd_release(&ap.handle, &rel_st);
            return SS_STORAGE;
        }
        *cp_valid = 1u;
    }

    fd = sc4(SYS_openat, AT_FDCWD, (long)"/dev/mem", O_RDWR | O_SYNC, 0);
    if (fd < 0) {
        csnd_snd_release(&ap.handle, &rel_st);
        return A9_CSND_IO;
    }
    page_base = (uintptr_t)ap.address & ~(uintptr_t)0xfffu;
    page_off = (uintptr_t)ap.address - page_base;
    map_len = (page_off + len + 0xfffu) & ~(uintptr_t)0xfffu;
    mapped = sc6(SYS_mmap, 0, (long)map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (long)page_base);
    sc1(SYS_close, fd);
    if (mapped < 0 && mapped > -4096) {
        csnd_snd_release(&ap.handle, &rel_st);
        return A9_CSND_IO;
    }
    dst = (volatile uint8_t *)(uintptr_t)mapped + page_off;
    for (i = 0; i < len; i++) dst[i] = src[i];
    __asm__ volatile("dsb sy" ::: "memory");
    sc2(SYS_munmap, mapped, (long)map_len);

    xf.ap_handle = ap.handle;
    xf.ap_offset = 0;
    xf.cp_handle = cp->handle;
    xf.cp_offset = 0;
    xf.length = len;
    csnd_snd_transfer(&xf, &st);
    csnd_snd_release(&ap.handle, &rel_st);
    return (st == 0u) ? SS_OK : A9_CSND_IO;
}

static void register_kind_addr(const a9_kind_plan_t *p, uint64_t addr, uint32_t len, int is_stock) {
    a9_reg_t reg, rem;
    uint32_t st = 0xffffffffu, ust = 0xffffffffu;
    memset(&reg, 0, sizeof(reg));
    reg.enable = 1u;
    reg.kind = p->kind;
    reg.address = addr;
    reg.length = len;
    reg.priority = p->priority;
    reg.format = 0u; /* f0 */
    reg.continuous = is_stock ? p->continuous : 0u;
    reg.loop = is_stock ? p->loop : 0u;
    reg.first_only = is_stock ? p->first_only : 0u;
    csnd_snd_register(&reg, &st);
    if (st == 131u) {
        memset(&rem, 0, sizeof(rem));
        rem.kind = p->kind;
        csnd_snd_register(&rem, &ust);
        if (ust == 0u) {
            st = 0xffffffffu;
            csnd_snd_register(&reg, &st);
        }
    }
}

static void restore_stock_locked(void) {
    uint32_t i;
    uint32_t off[NUM_KINDS], lens[NUM_KINDS];
    uint32_t total = 0;
    for (i = 0; i < NUM_KINDS; i++) {
        uint32_t len = 0;
        off[i] = total;
        lens[i] = 0;
        if ((custom_registered_mask & (1u << i)) == 0u) continue;
        if (read_stock_file(kind_plans[i].stock_path, engine_payload + total,
                            sizeof(engine_payload) - total, &len) == 0) {
            lens[i] = len;
            total += len;
        }
    }
    if (total > 0u &&
        xfer_to_cp(engine_payload, total, &shared_cp, &shared_cp_valid) == SS_OK) {
        for (i = 0; i < NUM_KINDS; i++) {
            if (lens[i] > 0u) {
                register_kind_addr(&kind_plans[i], shared_cp.address + off[i], lens[i], 1);
                custom_registered_mask &= ~(1u << i);
            }
        }
    }
    for (i = 0; i < NUM_KINDS; i++) {
        if (custom_registered_mask & (1u << i)) {
            a9_reg_t rem;
            uint32_t ust = 0;
            memset(&rem, 0, sizeof(rem));
            rem.kind = kind_plans[i].kind;
            csnd_snd_register(&rem, &ust);
            custom_registered_mask &= ~(1u << i);
        }
    }
}

static void scale_f0_volume(uint8_t *buf, uint32_t len, uint32_t vol_gain) {
    uint32_t off, i;
    if (!buf || vol_gain <= 1u) return;
    if (vol_gain > 3u) vol_gain = 3u;
    for (off = 0; off + 32u <= len; off += 32u) {
        uint32_t sh_in = (uint32_t)(buf[off] & 7u);
        int32_t smp[31];
        uint32_t peak = 0u, sh_out = 0u;
        for (i = 0; i < 31u; i++) {
            int32_t raw = (int32_t)(int8_t)buf[off + 1u + i];
            int32_t v = (raw << sh_in) * (int32_t)vol_gain;
            if (v > 16256) v = 16256;
            if (v < -16384) v = -16384;
            uint32_t a = (uint32_t)(v < 0 ? -v : v);
            smp[i] = v;
            if (a > peak) peak = a;
        }
        while (sh_out < 7u && peak > (127u << sh_out)) sh_out++;
        buf[off] = (uint8_t)sh_out;
        for (i = 0; i < 31u; i++) {
            int32_t v = smp[i];
            uint32_t a = (uint32_t)(v < 0 ? -v : v);
            uint32_t q = (a + (sh_out ? (1u << (sh_out - 1u)) : 0u)) >> sh_out;
            if (v >= 0 && q > 127u) q = 127u;
            if (v < 0 && q > 128u) q = 128u;
            buf[off + 1u + i] = (uint8_t)(v < 0 ? -(int32_t)q : (int32_t)q);
        }
    }
}

static int apply_selection_locked(uint32_t sel) {
    uint32_t len = 0;
    uint32_t i;
    int rc;
    if (sel == 0u) {
        restore_stock_locked();
        return SS_OK;
    }
    if (sel > A9_CSND_SLOT_COUNT) return SS_INVALID;
    rc = a9_store_read_slot_payload(sel - 1u, engine_payload, sizeof(engine_payload), &len, 0);
    if (rc != SS_OK) {
        restore_stock_locked();
        return rc;
    }
    scale_f0_volume(engine_payload, len, a9_store_get_volume());
    rc = xfer_to_cp(engine_payload, len, &shared_cp, &shared_cp_valid);
    if (rc != SS_OK) return rc;
    for (i = 0; i < NUM_KINDS; i++) {
        register_kind_addr(&kind_plans[i], shared_cp.address, len, 0);
        custom_registered_mask |= (1u << i);
    }
    return SS_OK;
}

void a9_engine_boot_init(void) {
    uint32_t sel;
    a9_store_init();
    lock_enter();
    if (!boot_initialized) {
        boot_initialized = 1u;
        sel = a9_store_get_selected();
        if (sel >= 1u && sel <= A9_CSND_SLOT_COUNT) {
            (void)apply_selection_locked(sel);
        }
    }
    lock_leave();
}

void a9_engine_on_resume(int realloc_cp) {
    uint32_t sel;
    a9_store_init();
    lock_enter();
    boot_initialized = 1u;
    if (realloc_cp && shared_cp_valid) {
        uint32_t rel_st = 0xffffffffu;
        csnd_snd_release(&shared_cp.handle, &rel_st);
        memset(&shared_cp, 0, sizeof(shared_cp));
        shared_cp_valid = 0u;
        custom_registered_mask = 0u;
    }
    sel = a9_store_get_selected();
    if (sel >= 1u && sel <= A9_CSND_SLOT_COUNT) {
        if (apply_selection_locked(sel) != SS_OK && shared_cp_valid) {
            uint32_t rel_st = 0xffffffffu;
            csnd_snd_release(&shared_cp.handle, &rel_st);
            memset(&shared_cp, 0, sizeof(shared_cp));
            shared_cp_valid = 0u;
            custom_registered_mask = 0u;
            (void)apply_selection_locked(sel);
        }
    }
    lock_leave();
}

void a9_hook_snd_init_worker(void *self) {
    csnd_orig_snd_init_worker(self);
    a9_engine_on_resume(1);
}

void a9_hook_sequence_power_on(void *self) {
    csnd_orig_sequence_power_on(self);
    a9_engine_on_resume(1);
}

void a9_hook_sequence_set_audio_signals(void *self) {
    uint32_t mode = 0u;
    csnd_orig_sequence_set_audio(self);
    if (self) {
        mode = *(const uint32_t *)((const uint8_t *)self + 0x14);
    }
    if (mode != 2u) {
        a9_engine_on_resume(0);
    }
}

int a9_engine_apply_selection(uint32_t sel) {
    int rc;
    a9_engine_boot_init();
    lock_enter();
    rc = apply_selection_locked(sel);
    lock_leave();
    return rc;
}

static int preview_slot_volume_locked(uint32_t slot, uint32_t vol_step) {
    uint32_t len = 0;
    int rc;
    a9_play_t stop_req, play_req;
    uint32_t st = 0;
    memset(&stop_req, 0, sizeof(stop_req));
    stop_req.kind = 3u;
    csnd_snd_play_ctl(&stop_req, &st);

    rc = a9_store_read_slot_payload(slot, engine_payload, sizeof(engine_payload), &len, 0);
    if (rc != SS_OK) {
        preview_active = 0;
        return rc;
    }
    scale_f0_volume(engine_payload, len, vol_step);
    rc = xfer_to_cp(engine_payload, len, &shared_cp, &shared_cp_valid);
    if (rc != SS_OK) {
        preview_active = 0;
        return rc;
    }
    register_kind_addr(&kind_plans[0], shared_cp.address, len, 0);
    custom_registered_mask |= 1u;
    memset(&play_req, 0, sizeof(play_req));
    play_req.kind = 3u;
    play_req.count = 1u;
    play_req.enable = 1u;
    csnd_snd_play_ctl(&play_req, &st);
    preview_active = 1u;
    return SS_OK;
}

int a9_engine_preview_slot(uint32_t slot) {
    int rc;
    a9_engine_boot_init();
    if (slot >= A9_CSND_SLOT_COUNT) return SS_INVALID;
    lock_enter();
    rc = preview_slot_volume_locked(slot, a9_store_get_volume());
    lock_leave();
    return rc;
}

int a9_engine_preview_volume(uint32_t vol_step) {
    uint32_t sel, slot = 0xffffffffu, i;
    int rc;
    a9_engine_boot_init();
    if (vol_step < 1u || vol_step > 3u) return SS_INVALID;
    sel = a9_store_get_selected();
    if (sel >= 1u && sel <= A9_CSND_SLOT_COUNT) {
        slot = sel - 1u;
    } else {
        for (i = 0; i < A9_CSND_SLOT_COUNT; i++) {
            a9_slot_meta m;
            if (a9_store_get_slot_meta(i, &m) == SS_OK && m.filled) {
                slot = i;
                break;
            }
        }
    }
    if (slot >= A9_CSND_SLOT_COUNT) return SS_OK;
    lock_enter();
    rc = preview_slot_volume_locked(slot, vol_step);
    lock_leave();
    return rc;
}

void a9_engine_preview_stop(void) {
    a9_play_t stop_req;
    uint32_t st = 0;
    if (!boot_initialized) return;
    lock_enter();
    if (preview_active) {
        memset(&stop_req, 0, sizeof(stop_req));
        stop_req.kind = 3u;
        csnd_snd_play_ctl(&stop_req, &st);
        preview_active = 0;
        (void)apply_selection_locked(a9_store_get_selected());
    }
    lock_leave();
}

void a9_engine_refresh_if_active(uint32_t slot) {
    a9_engine_boot_init();
    lock_enter();
    if (a9_store_get_selected() == slot + 1u) {
        (void)apply_selection_locked(slot + 1u);
    }
    lock_leave();
}
