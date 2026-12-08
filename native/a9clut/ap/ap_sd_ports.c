#include "ap_clut.h"
#include "cache_common.h"

/* ============================================================================
 * Sony A9M3 (4.00) AP Storage & SD Card Ports (p4l_ports implementation)
 * - Internal /setting/clut/looks/ -> direct Linux AArch64 syscalls (svc #0)
 * - SD card :/PRIVATE/M4ROOT/GENERAL/LUT/ -> verified Sony Fsys_* wrappers
 * ============================================================================ */

#define SYS_mkdirat   34L
#define SYS_unlinkat  35L
#define SYS_openat    56L
#define SYS_close     57L
#define SYS_read      63L
#define SYS_write     64L
#define SYS_fsync     82L
#define AT_FDCWD     (-100L)

#define O_RDONLY      0
#define O_WRONLY      1
#define O_CREAT       0100
#define O_EXCL        0200
#define O_TRUNC       01000
#define O_DIRECTORY   040000 /* AArch64 Linux O_DIRECTORY = 040000 */

#define SD_FD_TAG     (1ULL << 63)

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

static int is_sd_path(const char *path) {
    return path && path[0] >= 'A' && path[0] <= 'Z' && path[1] == ':';
}

/* Snapshot 112-byte media row for selected SD slot (0 or 1).
 * Automatically picks the only ready card if selected slot isn't ready. */
static int32_t port_snapshot(void *opaque, uint8_t row[112]) {
    uint32_t card = opaque ? *(uint32_t *)opaque : 0u;
    const uint8_t *media = clut_native_media_get();
    if (!media || !row) return -1;
    if (card > 1u) card = 0u;

    const uint8_t *e = media + card * 0x70u;
    uint32_t st = 0;
    cache_copy(&st, e + 0x1cu, 4u);
    if ((st != 3u && st != 9u) || e[0x19u] < 'A' || e[0x19u] > 'Z') {
        const uint8_t *alt = media + (card ^ 1u) * 0x70u;
        uint32_t ast = 0;
        cache_copy(&ast, alt + 0x1cu, 4u);
        if ((ast == 3u || ast == 9u) && alt[0x19u] >= 'A' && alt[0x19u] <= 'Z') {
            e = alt;
        }
    }
    cache_copy(row, e, 112u);
    return 0;
}

/* Stateful Fsys_FindFirst/Next iterator cached per scan ordinal */
typedef struct {
    uint8_t *fileinfo;
    uint32_t next_ord;
    uint32_t active;
    char     last_dir[96];
} sd_enum_state;

static sd_enum_state g_sd_enum;

static void sd_enum_reset(void) {
    if (g_sd_enum.fileinfo) {
        clut_free(g_sd_enum.fileinfo);
        g_sd_enum.fileinfo = NULL;
    }
    g_sd_enum.active = 0u;
    g_sd_enum.next_ord = 0u;
    g_sd_enum.last_dir[0] = 0;
}

static int32_t port_list(void *opaque, const char *directory, uint32_t ordinal,
                         char name[64], uint32_t *regular) {
    (void)opaque;
    if (!directory || !name || !regular) return -1;
    if (ordinal == 0u || !g_sd_enum.active || ordinal != g_sd_enum.next_ord) {
        sd_enum_reset();
        char pat[128];
        uint32_t i = 0;
        while (directory[i] && i < 120u) { pat[i] = directory[i]; i++; }
        pat[i++] = '*';
        pat[i] = 0;

        g_sd_enum.fileinfo = (uint8_t *)clut_malloc(4096u);
        if (!g_sd_enum.fileinfo) return -1;
        for (uint32_t z = 0; z < 4096u; z++) g_sd_enum.fileinfo[z] = 0;

        int st = clut_find_first(pat, g_sd_enum.fileinfo);
        if (st == 4) { /* EOF / empty directory */
            sd_enum_reset();
            return 0;
        }
        if (st != 0) {
            sd_enum_reset();
            return -1;
        }
        g_sd_enum.active = 1u;
        g_sd_enum.next_ord = 0u;
    } else {
        int st = clut_find_next(g_sd_enum.fileinfo);
        if (st == 4) {
            sd_enum_reset();
            return 0;
        }
        if (st != 0) {
            sd_enum_reset();
            return -1;
        }
    }

    const uint8_t *fi = g_sd_enum.fileinfo;
    const char *nm = NULL;
    cache_copy(&nm, fi, 8u);
    if (!nm || (uintptr_t)nm < (uintptr_t)fi || (uintptr_t)nm >= (uintptr_t)fi + 4096u) {
        sd_enum_reset();
        return -1;
    }
    uint32_t nlen = 0;
    while (nlen < 63u && (uintptr_t)nm + nlen < (uintptr_t)fi + 4096u && nm[nlen]) {
        name[nlen] = nm[nlen];
        nlen++;
    }
    name[nlen] = 0;
    /* Reject entries whose filename exceeds 63 UTF-8 bytes by marking non-regular */
    uint32_t truncated = ((uintptr_t)nm + nlen < (uintptr_t)fi + 4096u && nm[nlen] != 0) ? 1u : 0u;
    uint32_t is_dir = (fi[0x26u] & 0x10u) ? 1u : 0u;
    *regular = (!is_dir && !truncated) ? 1u : 0u;
    g_sd_enum.next_ord = ordinal + 1u;
    return 1;
}

static int32_t port_open(void *opaque, const char *path, uint32_t mode, uint64_t *fd_out) {
    (void)opaque;
    if (!path || !fd_out) return -1;
    if (is_sd_path(path)) {
        if (mode != P4L_READ) return -1; /* Never write to SD card */
        uint64_t h = 0;
        if (clut_fsys_open(path, 0u, &h) != 0) return -1;
        *fd_out = h | SD_FD_TAG;
        return 0;
    }
    long flags = O_RDONLY;
    if (mode == P4L_EXCLUSIVE) flags = O_WRONLY | O_CREAT | O_EXCL;
    else if (mode == P4L_REPLACE) flags = O_WRONLY | O_CREAT | O_TRUNC;
    long fd = sc4(SYS_openat, AT_FDCWD, (long)path, flags, 0644);
    if (fd < 0) return fd == -2 && mode == P4L_READ ? P4L_NOTFOUND : P4L_IO;
    *fd_out = (uint64_t)fd;
    return 0;
}

static int32_t port_read(void *opaque, uint64_t fd, void *buf, uint32_t cap, uint32_t *got) {
    (void)opaque;
    if (!buf || !got) return -1;
    if (fd & SD_FD_TAG) {
        size_t n = 0;
        if (clut_fsys_read(fd & ~SD_FD_TAG, buf, (size_t)cap, &n) != 0) return -1;
        *got = (uint32_t)n;
        return 0;
    }
    long r = sc3(SYS_read, (long)fd, (long)buf, (long)cap);
    if (r < 0) return -1;
    *got = (uint32_t)r;
    return 0;
}

static int32_t port_write(void *opaque, uint64_t fd, const void *buf, uint32_t len, uint32_t *wrote) {
    (void)opaque;
    if (!buf || !wrote || (fd & SD_FD_TAG)) return -1;
    long w = sc3(SYS_write, (long)fd, (long)buf, (long)len);
    if (w < 0) return -1;
    *wrote = (uint32_t)w;
    return 0;
}

static int32_t port_sync(void *opaque, uint64_t fd) {
    (void)opaque;
    if (fd & SD_FD_TAG) return 0;
    return (sc1(SYS_fsync, (long)fd) < 0) ? -1 : 0;
}

static int32_t port_close(void *opaque, uint64_t fd) {
    (void)opaque;
    if (fd & SD_FD_TAG) {
        return (clut_fsys_close(fd & ~SD_FD_TAG) != 0) ? -1 : 0;
    }
    return (sc1(SYS_close, (long)fd) < 0) ? -1 : 0;
}

static int32_t port_remove(void *opaque, const char *path) {
    (void)opaque;
    if (!path || is_sd_path(path)) return -1;
    (void)sc3(SYS_unlinkat, AT_FDCWD, (long)path, 0);
    return 0;
}

static int32_t port_prepare(void *opaque) {
    (void)opaque;
    /* Create /setting/clut and /setting/clut/looks (ignore EEXIST) */
    long rc = sc3(SYS_mkdirat, AT_FDCWD, (long)"/setting/clut", 0755);
    if (rc < 0 && rc != -17) return P4L_IO;
    rc = sc3(SYS_mkdirat, AT_FDCWD, (long)P4L_INTERNAL_DIR, 0755);
    return rc < 0 && rc != -17 ? P4L_IO : P4L_OK;
}

static int32_t port_dirsync(void *opaque) {
    (void)opaque;
    long dfd = sc4(SYS_openat, AT_FDCWD, (long)P4L_INTERNAL_DIR, O_RDONLY | O_DIRECTORY, 0);
    if (dfd < 0) return P4L_IO;
    long sync_rc = sc1(SYS_fsync, dfd);
    long close_rc = sc1(SYS_close, dfd);
    return sync_rc < 0 || close_rc < 0 ? P4L_IO : P4L_OK;
}

static int32_t port_noop(void *opaque) {
    (void)opaque;
    return 0;
}

/* Recovery also does optional housekeeping. During selector bootstrap allow
 * only internal read handles: no mkdir, GC, or compiled-cache replacement.
 * Only the storage owner runs recovery; UI snapshots never use these ports. */
static int32_t metadata_open(void *opaque, const char *path, uint32_t mode, uint64_t *fd) {
    if (mode != P4L_READ || is_sd_path(path)) return P4L_IO;
    return port_open(opaque, path, mode, fd);
}
static int32_t metadata_keep(void *opaque, const char *path) {
    (void)opaque; (void)path;
    return P4L_OK;
}
int32_t a9clut_ap_recover_metadata(p4l_context *ctx) {
    ctx->io.prepare = port_noop; /* no directories needed for reads */
    ctx->io.remove = metadata_keep;
    ctx->io.open = metadata_open;
    int32_t rc = p4_library_recover(ctx);
    ctx->io.open = port_open;
    ctx->io.remove = port_remove;
    ctx->io.prepare = port_prepare;
    return rc;
}

void a9clut_ap_fill_ports(p4l_ports *ports, uint32_t *card_index_ptr) {
    ports->opaque   = card_index_ptr;
    ports->snapshot = port_snapshot;
    ports->list     = port_list;
    ports->open     = port_open;
    ports->read     = port_read;
    ports->write    = port_write;
    ports->sync     = port_sync;
    ports->close    = port_close;
    ports->remove   = port_remove;
    ports->prepare  = port_prepare;
    ports->dirsync  = port_dirsync;
    ports->canceled = port_noop;
}
