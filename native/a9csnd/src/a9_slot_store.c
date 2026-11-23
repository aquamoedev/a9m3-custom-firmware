#include "a9csnd.h"
#include <string.h>

extern void *csnd_malloc(size_t);
extern void csnd_free(void *);

/* Direct Linux AArch64 syscalls for reading stock avsystemsound .bin files
 * wrapper availability and remains 100% testable in Unicorn. */
#define SYS_mkdirat   34L
#define SYS_unlinkat  35L
#define SYS_renameat  38L
#define SYS_openat    56L
#define SYS_close     57L
#define SYS_read      63L
#define SYS_write     64L
#define SYS_fsync     82L
#define AT_FDCWD     (-100L)
#define O_RDONLY      0
#define O_WRONLY      1
#define O_CREAT       0100
#define O_TRUNC       01000

static inline long sc1(long n, long a0) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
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

static const char store_dir[] = "/setting/csnd";
static const char selected_path[] = "/setting/csnd_sel.bin";
static const char selected_tmp[] = "/setting/csnd_sel.tmp";
static const char volume_path[] = "/setting/csnd_vol.bin";
static const char volume_tmp[] = "/setting/csnd_vol.tmp";
static const char *const slot_paths[A9_CSND_SLOT_COUNT] = {
    "/setting/csnd_a.bin",
    "/setting/csnd_b.bin",
    "/setting/csnd_c.bin",
    "/setting/csnd_d.bin"
};
static const char *const slot_tmps[A9_CSND_SLOT_COUNT] = {
    "/setting/csnd_a.tmp",
    "/setting/csnd_b.tmp",
    "/setting/csnd_c.tmp",
    "/setting/csnd_d.tmp"
};

static const uint8_t magic_v1[8] = {'A','9','C','S','N','D','0','1'};
static const uint8_t magic_v2[8] = {'A','9','C','S','N','D','0','2'};

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static int write_all_fd(long fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        long w = sc3(SYS_write, fd, (long)(buf + off), (long)(len - off));
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int read_all_path(const char *path, uint8_t *buf, size_t cap, size_t *out_len) {
    long fd = sc4(SYS_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
    size_t total = 0;
    if (fd < 0) return -1;
    while (total < cap) {
        long r = sc3(SYS_read, fd, (long)(buf + total), (long)(cap - total));
        if (r < 0) { sc1(SYS_close, fd); return -1; }
        if (r == 0) break;
        total += (size_t)r;
    }
    sc1(SYS_close, fd);
    *out_len = total;
    return 0;
}

static int atomic_write_two(const char *tmp_path, const char *dst_path,
                            const uint8_t *hdr, size_t hdr_len,
                            const uint8_t *body, size_t body_len) {
    long fd;
    sc3(SYS_mkdirat, AT_FDCWD, (long)store_dir, 0755);
    fd = sc4(SYS_openat, AT_FDCWD, (long)tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    if (hdr && hdr_len && write_all_fd(fd, hdr, hdr_len) != 0) {
        sc1(SYS_close, fd);
        sc3(SYS_unlinkat, AT_FDCWD, (long)tmp_path, 0);
        return -1;
    }
    if (body && body_len && write_all_fd(fd, body, body_len) != 0) {
        sc1(SYS_close, fd);
        sc3(SYS_unlinkat, AT_FDCWD, (long)tmp_path, 0);
        return -1;
    }
    sc1(SYS_fsync, fd);
    sc1(SYS_close, fd);
    if (sc4(SYS_renameat, AT_FDCWD, (long)tmp_path, AT_FDCWD, (long)dst_path) < 0) {
        sc3(SYS_unlinkat, AT_FDCWD, (long)tmp_path, 0);
        return -1;
    }
    return 0;
}

static a9_slot_meta slot_cache[A9_CSND_SLOT_COUNT];
static uint32_t selected_cache;
static uint32_t volume_cache = 1u;
static uint32_t store_initialized;
static uint32_t store_lock;

static inline void st_enter(void) {
    uint32_t exp;
    do { exp = 0; } while (!__atomic_compare_exchange_n(&store_lock, &exp, 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED));
}
static inline void st_leave(void) {
    __atomic_store_n(&store_lock, 0u, __ATOMIC_RELEASE);
}

static void reload_slot_meta(uint32_t slot) {
    uint8_t hdr[80];
    size_t got = 0;
    a9_slot_meta m;
    memset(&m, 0, sizeof(m));
    if (slot >= A9_CSND_SLOT_COUNT) return;
    if (read_all_path(slot_paths[slot], hdr, sizeof(hdr), &got) != 0) {
        slot_cache[slot] = m;
        return;
    }
    if (got >= sizeof(hdr) && memcmp(hdr, magic_v2, 8) == 0) {
        uint32_t f0_len = rd_le32(hdr + 8);
        uint32_t name_len = rd_le32(hdr + 12);
        if (f0_len > 0 && f0_len <= A9_CSND_HOOK_PAYLOAD_BYTES && (f0_len & 31u) == 0) {
            if (name_len >= A9_CSND_MEDIA_NAME_BYTES) name_len = A9_CSND_MEDIA_NAME_BYTES - 1;
            m.filled = 1;
            m.payload_bytes = f0_len;
            memcpy(m.media_name, hdr + 16, name_len);
            m.media_name[name_len] = 0;
        }
    } else if (got >= 12 && memcmp(hdr, magic_v1, 8) == 0) {
        uint32_t f0_len = rd_le32(hdr + 8);
        if (f0_len > 0 && f0_len <= A9_CSND_HOOK_PAYLOAD_BYTES && (f0_len & 31u) == 0) {
            m.filled = 1;
            m.payload_bytes = f0_len;
            memcpy(m.media_name, "Custom.wav", 11);
        }
    }
    slot_cache[slot] = m;
}

void a9_store_init(void) {
    uint8_t sel_buf[4];
    size_t got = 0;
    uint32_t i, val = 0, vval = 1u;
    st_enter();
    if (!store_initialized) {
        sc3(SYS_mkdirat, AT_FDCWD, (long)store_dir, 0755);
        for (i = 0; i < A9_CSND_SLOT_COUNT; i++) reload_slot_meta(i);
        if (read_all_path(selected_path, sel_buf, sizeof(sel_buf), &got) == 0 && got == 4) {
            val = rd_le32(sel_buf);
            if (val > A9_CSND_SLOT_COUNT || (val >= 1 && !slot_cache[val - 1].filled)) val = 0;
        }
        selected_cache = val;
        got = 0;
        if (read_all_path(volume_path, sel_buf, sizeof(sel_buf), &got) == 0 && got == 4) {
            vval = rd_le32(sel_buf);
            if (vval < 1u || vval > 3u) vval = 1u;
        }
        volume_cache = vval;
        store_initialized = 1;
    }
    st_leave();
}

uint32_t a9_store_get_volume(void) {
    uint32_t v;
    a9_store_init();
    st_enter();
    v = volume_cache;
    st_leave();
    return v;
}

int a9_store_set_volume(uint32_t vol_step) {
    uint8_t buf[4];
    a9_store_init();
    if (vol_step < 1u || vol_step > 3u) return SS_INVALID;
    st_enter();
    wr_le32(buf, vol_step);
    if (atomic_write_two(volume_tmp, volume_path, buf, 4, 0, 0) != 0) {
        st_leave();
        return SS_STORAGE;
    }
    volume_cache = vol_step;
    st_leave();
    return SS_OK;
}

uint32_t a9_store_get_selected(void) {
    uint32_t v;
    a9_store_init();
    st_enter();
    v = selected_cache;
    if (v >= 1 && v <= A9_CSND_SLOT_COUNT && !slot_cache[v - 1].filled) v = 0;
    st_leave();
    return v;
}

int a9_store_set_selected(uint32_t sel) {
    uint8_t buf[4];
    a9_store_init();
    st_enter();
    if (sel > A9_CSND_SLOT_COUNT || (sel >= 1 && !slot_cache[sel - 1].filled)) {
        st_leave();
        return SS_INVALID;
    }
    wr_le32(buf, sel);
    if (atomic_write_two(selected_tmp, selected_path, buf, 4, 0, 0) != 0) {
        st_leave();
        return SS_STORAGE;
    }
    selected_cache = sel;
    st_leave();
    return SS_OK;
}

int a9_store_get_slot_meta(uint32_t slot, a9_slot_meta *out) {
    a9_store_init();
    if (slot >= A9_CSND_SLOT_COUNT || !out) return SS_INVALID;
    st_enter();
    *out = slot_cache[slot];
    st_leave();
    return SS_OK;
}

int a9_store_read_slot_payload(uint32_t slot, uint8_t *buf, uint32_t cap,
                               uint32_t *out_len, char media_name[A9_CSND_MEDIA_NAME_BYTES]) {
    uint8_t *file_buf;
    size_t got = 0;
    int rc = SS_CORRUPT;
    a9_store_init();
    if (slot >= A9_CSND_SLOT_COUNT || !buf || !out_len) return SS_INVALID;
    file_buf = (uint8_t *)csnd_malloc(80u + A9_CSND_HOOK_PAYLOAD_BYTES);
    if (!file_buf) return SS_STORAGE;
    if (read_all_path(slot_paths[slot], file_buf, 80u + A9_CSND_HOOK_PAYLOAD_BYTES, &got) != 0) {
        csnd_free(file_buf);
        return A9_CSND_IO;
    }
    if (got >= 80 && memcmp(file_buf, magic_v2, 8) == 0) {
        uint32_t f0_len = rd_le32(file_buf + 8);
        uint32_t name_len = rd_le32(file_buf + 12);
        if (f0_len > 0 && f0_len <= cap && f0_len <= A9_CSND_HOOK_PAYLOAD_BYTES &&
            (f0_len & 31u) == 0 && 80u + f0_len == got) {
            memcpy(buf, file_buf + 80, f0_len);
            *out_len = f0_len;
            if (media_name) {
                memset(media_name, 0, A9_CSND_MEDIA_NAME_BYTES);
                if (name_len >= A9_CSND_MEDIA_NAME_BYTES) name_len = A9_CSND_MEDIA_NAME_BYTES - 1;
                memcpy(media_name, file_buf + 16, name_len);
            }
            rc = SS_OK;
        }
    } else if (got >= 12 && memcmp(file_buf, magic_v1, 8) == 0) {
        uint32_t f0_len = rd_le32(file_buf + 8);
        if (f0_len > 0 && f0_len <= cap && f0_len <= A9_CSND_HOOK_PAYLOAD_BYTES &&
            (f0_len & 31u) == 0 && 12u + f0_len == got) {
            memcpy(buf, file_buf + 12, f0_len);
            *out_len = f0_len;
            if (media_name) {
                memset(media_name, 0, A9_CSND_MEDIA_NAME_BYTES);
                memcpy(media_name, "Custom.wav", 10);
            }
            rc = SS_OK;
        }
    }
    csnd_free(file_buf);
    return rc;
}

int a9_store_write_slot(uint32_t slot, const char *media_name, size_t name_len,
                        const uint8_t *f0, uint32_t f0_len) {
    uint8_t hdr[80];
    size_t copy_n;
    a9_store_init();
    if (slot >= A9_CSND_SLOT_COUNT || !f0 || f0_len == 0 ||
        f0_len > A9_CSND_HOOK_PAYLOAD_BYTES || (f0_len & 31u) != 0)
        return SS_INVALID;
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, magic_v2, 8);
    wr_le32(hdr + 8, f0_len);
    copy_n = name_len;
    if (copy_n >= A9_CSND_MEDIA_NAME_BYTES) {
        copy_n = A9_CSND_MEDIA_NAME_BYTES - 1;
        while (copy_n && (((uint8_t)media_name[copy_n] & 0xc0u) == 0x80u)) --copy_n;
    }
    wr_le32(hdr + 12, (uint32_t)copy_n);
    if (media_name && copy_n) memcpy(hdr + 16, media_name, copy_n);
    st_enter();
    if (atomic_write_two(slot_tmps[slot], slot_paths[slot], hdr, sizeof(hdr), f0, f0_len) != 0) {
        st_leave();
        return SS_STORAGE;
    }
    slot_cache[slot].filled = 1;
    slot_cache[slot].payload_bytes = f0_len;
    memset(slot_cache[slot].media_name, 0, A9_CSND_MEDIA_NAME_BYTES);
    if (media_name && copy_n) memcpy(slot_cache[slot].media_name, media_name, copy_n);
    st_leave();
    return SS_OK;
}

int a9_store_delete_slot(uint32_t slot) {
    a9_store_init();
    if (slot >= A9_CSND_SLOT_COUNT) return SS_INVALID;
    if (a9_store_get_selected() == slot + 1u) {
        if (a9_store_set_selected(0) != SS_OK) return SS_STORAGE;
    }
    st_enter();
    sc3(SYS_unlinkat, AT_FDCWD, (long)slot_paths[slot], 0);
    memset(&slot_cache[slot], 0, sizeof(slot_cache[slot]));
    st_leave();
    return SS_OK;
}

int a9_store_delete_all(void) {
    uint32_t i;
    a9_store_init();
    if (a9_store_set_selected(0) != SS_OK) return SS_STORAGE;
    st_enter();
    for (i = 0; i < A9_CSND_SLOT_COUNT; i++) {
        sc3(SYS_unlinkat, AT_FDCWD, (long)slot_paths[i], 0);
        memset(&slot_cache[i], 0, sizeof(slot_cache[i]));
    }
    st_leave();
    return SS_OK;
}
