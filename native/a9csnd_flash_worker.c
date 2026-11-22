/* Streaming /usr file installer & preflight worker for A9M3 (Jiritsu).
 *
 * Unlike a9m3_large_file.c (which requires staging all 194 MB in /tmp), this
 * worker keeps only one <=512 KiB chunk in /tmp/jiritsu/a9csnd.chunk at a time,
 * supports growing/shrinking existing /usr files via O_RDWR + pwrite64 +
 * ftruncate (so it succeeds even if /usr/lib rejects new inode creation),
 * remounts /usr RW -> RO cleanly, and verifies SHA-256 on camera.
 *
 * Commands (written to /tmp/jiritsu/a9csnd.request):
 *   cmd = 1: PREFLIGHT  (read-only: /dev/nflasha5[0..7], /usr statfs, target sha256)
 *   cmd = 2: REMOUNT_RW (remount /usr RW)
 *   cmd = 3: WRITE_CHUNK (open target O_RDWR, pwrite chunk at offset, optionally ftruncate)
 *   cmd = 4: HASH_VERIFY (compute SHA-256 of target over expected_size bytes)
 *   cmd = 5: REMOUNT_RO (sync & remount /usr RO)
 */
typedef unsigned long u64;
typedef unsigned int u32;
typedef long long i64;
typedef unsigned char u8;

#define SYS_UNLINKAT  35
#define SYS_MOUNT     40
#define SYS_STATFS    43
#define SYS_FTRUNCATE 46
#define SYS_OPENAT    56
#define SYS_CLOSE     57
#define SYS_READ      63
#define SYS_WRITE     64
#define SYS_PREAD64   67
#define SYS_PWRITE64  68
#define SYS_FSYNC     82
#define SYS_SYNC      81
#define SYS_GETPID    172
#define SYS_GETEUID   175

#define AT_FDCWD   -100
#define O_RDONLY   0
#define O_RDWR     2
#define O_WRONLY   1
#define O_CREAT    0100
#define O_TRUNC    01000
#define O_SYNC_RW  0x101002

#include "sha256.h"

static i64 sc(i64 no, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x0 __asm__("x0") = a, x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c, x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e, x5 __asm__("x5") = f;
    register i64 x8 __asm__("x8") = no;
    __asm__ volatile("svc 0" : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory", "cc");
    return x0;
}

static i64 op(const char *path, i64 flags, u32 mode) {
    return sc(SYS_OPENAT, AT_FDCWD, (i64)path, flags, mode, 0, 0);
}
static i64 close_fd(i64 fd) {
    return fd < 0 ? 0 : sc(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
}
static int same(const u8 *a, const u8 *b, u32 n) {
    for (u32 i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

#define REQUEST_PATH "/tmp/jiritsu/a9csnd.request"
#define RESULT_PATH  "/tmp/jiritsu/a9csnd.result"
#define CHUNK_PATH   "/tmp/jiritsu/a9csnd.chunk"
#define PLUGIN_PATH  "/tmp/jiritsu/libJit.so"
#define CHUNK_CAP    524288u

struct Request {
    u8 magic[8];          /* "A9CSFL1" */
    u32 cmd;              /* 1..5 */
    u32 chunk_bytes;      /* for cmd 3 */
    u64 offset;           /* for cmd 3 */
    u64 total_size;       /* for cmd 3 (truncate if last), cmd 4 */
    u32 truncate_flag;    /* 1 on final chunk */
    u32 reserved;
    u8 expected_sha256[32]; /* for cmd 4 */
    char target[256];
};

struct Report {
    u8 magic[8];          /* "A9CSFL1" */
    u32 version, cmd;
    i64 status;
    i64 euid, pid;
    u8 wbi[8];            /* /dev/nflasha5[0..7] */
    u64 usr_free_bytes;
    u64 target_size;
    u8 target_sha256[32];
    i64 remount_res;
    u32 mount_rw;
    u32 reserved;
};

static struct Request req;
static struct Report rep;
static u8 buf[CHUNK_CAP];
static u8 mounts[8192];
static u64 statfs_buf[16];

static i64 read_exact_at(i64 fd, u8 *out, u32 sz, u64 off) {
    u32 done = 0, retries = 0;
    while (done < sz) {
        i64 g = sc(SYS_PREAD64, fd, (i64)(out + done), sz - done, off + done, 0, 0);
        if (g == -4 && retries++ < 3) continue;
        if (g <= 0) return g < 0 ? g : -5;
        done += (u32)g;
    }
    return 0;
}

static i64 write_exact_at(i64 fd, const u8 *in, u32 sz, u64 off) {
    u32 done = 0, retries = 0;
    while (done < sz) {
        i64 w = sc(SYS_PWRITE64, fd, (i64)(in + done), sz - done, off + done, 0, 0);
        if (w == -4 && retries++ < 3) continue;
        if (w <= 0) return w < 0 ? w : -5;
        done += (u32)w;
    }
    return 0;
}

static i64 check_mount_rw(int want_rw) {
    i64 fd = op("/proc/mounts", O_RDONLY, 0);
    if (fd < 0) return fd;
    i64 n = sc(SYS_READ, fd, (i64)mounts, sizeof(mounts) - 1, 0, 0, 0);
    close_fd(fd);
    if (n <= 0) return -75;
    const char *pfx = "/dev/nflasha15 /usr ext2 ";
    u32 plen = 0;
    while (pfx[plen]) plen++;
    for (u32 i = 0; i + plen + 3 <= (u32)n; i++) {
        if ((!i || mounts[i - 1] == '\n') && same(mounts + i, (const u8 *)pfx, plen)) {
            if (mounts[i + plen] == 'r' &&
                mounts[i + plen + 1] == (want_rw ? 'w' : 'o') &&
                mounts[i + plen + 2] == ',') {
                return 0;
            }
            return -30;
        }
    }
    return -22;
}

static i64 hash_target(const char *path, u64 *out_size, u8 out[32]) {
    i64 fd = op(path, O_RDONLY, 0);
    if (fd < 0) return fd;
    SHA256 h;
    sha_init(&h);
    u64 total = 0;
    for (;;) {
        i64 r = sc(SYS_READ, fd, (i64)buf, CHUNK_CAP, 0, 0, 0);
        if (r == -4) continue;
        if (r < 0) { close_fd(fd); return r; }
        if (r == 0) break;
        sha_add(&h, buf, (u32)r);
        total += (u64)r;
    }
    close_fd(fd);
    *out_size = total;
    sha_end(&h, out);
    return 0;
}

__attribute__((visibility("default"))) void _init(void) {
    static const u8 magic[8] = {'A','9','C','S','F','L','1','\0'};
    for (u32 i = 0; i < 8; i++) rep.magic[i] = magic[i];
    rep.version = 1;
    rep.euid = sc(SYS_GETEUID, 0, 0, 0, 0, 0, 0);
    rep.pid = sc(SYS_GETPID, 0, 0, 0, 0, 0, 0);

    sc(SYS_UNLINKAT, AT_FDCWD, (i64)PLUGIN_PATH, 0, 0, 0, 0);
    sc(SYS_UNLINKAT, AT_FDCWD, (i64)RESULT_PATH, 0, 0, 0, 0);

    i64 rfd = op(REQUEST_PATH, O_RDONLY, 0);
    if (rfd < 0) { rep.status = rfd; goto write_res; }
    i64 rres = read_exact_at(rfd, (u8 *)&req, sizeof(req), 0);
    close_fd(rfd);
    if (rres != 0 || !same(req.magic, magic, 8)) { rep.status = -22; goto write_res; }
    rep.cmd = req.cmd;

    if (req.cmd == 1) {
        /* PREFLIGHT */
        i64 wfd = op("/dev/nflasha5", O_RDONLY, 0);
        if (wfd >= 0) {
            (void)read_exact_at(wfd, rep.wbi, 8, 0);
            close_fd(wfd);
        }
        if (sc(SYS_STATFS, (i64)"/usr", (i64)statfs_buf, 0, 0, 0, 0) == 0) {
            /* aarch64 struct statfs: f_bsize@8, f_bavail@32 */
            rep.usr_free_bytes = statfs_buf[1] * statfs_buf[4];
        }
        rep.mount_rw = (check_mount_rw(1) == 0) ? 1u : 0u;
        if (req.target[0]) {
            rep.status = hash_target(req.target, &rep.target_size, rep.target_sha256);
        } else {
            rep.status = 0;
        }
    } else if (req.cmd == 2) {
        /* REMOUNT_RW */
        rep.remount_res = sc(SYS_MOUNT, 0, (i64)"/usr", 0, 0xC30UL, 0, 0);
        rep.status = check_mount_rw(1);
        rep.mount_rw = (rep.status == 0) ? 1u : 0u;
    } else if (req.cmd == 3) {
        /* WRITE_CHUNK */
        if (!req.target[0] || req.chunk_bytes > CHUNK_CAP) {
            rep.status = -22; goto write_res;
        }
        if (req.chunk_bytes > 0) {
            i64 cfd = op(CHUNK_PATH, O_RDONLY, 0);
            if (cfd < 0) { rep.status = cfd; goto write_res; }
            i64 cr = read_exact_at(cfd, buf, req.chunk_bytes, 0);
            close_fd(cfd);
            if (cr != 0) { rep.status = cr; goto write_res; }
        }
        i64 tfd = op(req.target, O_RDWR, 0);
        if (tfd < 0) { rep.status = tfd; goto write_res; }
        if (req.chunk_bytes > 0) {
            i64 wr = write_exact_at(tfd, buf, req.chunk_bytes, req.offset);
            if (wr != 0) { close_fd(tfd); rep.status = wr; goto write_res; }
        }
        if (req.truncate_flag) {
            i64 tr = sc(SYS_FTRUNCATE, tfd, (i64)req.total_size, 0, 0, 0, 0);
            if (tr != 0) { close_fd(tfd); rep.status = tr; goto write_res; }
        }
        sc(SYS_FSYNC, tfd, 0, 0, 0, 0, 0);
        close_fd(tfd);
        rep.status = 0;
    } else if (req.cmd == 4) {
        /* HASH_VERIFY */
        rep.status = hash_target(req.target, &rep.target_size, rep.target_sha256);
        if (rep.status == 0) {
            if (rep.target_size != req.total_size ||
                !same(rep.target_sha256, req.expected_sha256, 32)) {
                rep.status = -116;
            }
        }
    } else if (req.cmd == 5) {
        /* REMOUNT_RO */
        sc(SYS_SYNC, 0, 0, 0, 0, 0, 0);
        rep.remount_res = sc(SYS_MOUNT, 0, (i64)"/usr", 0, 0xC31UL, 0, 0);
        rep.status = check_mount_rw(0);
        rep.mount_rw = (rep.status == 0) ? 0u : 1u;
    } else {
        rep.status = -22;
    }

write_res:
    {
        i64 out_fd = op(RESULT_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (out_fd >= 0) {
            u32 done = 0;
            while (done < sizeof(rep)) {
                i64 w = sc(SYS_WRITE, out_fd, (i64)((u8 *)&rep + done),
                           sizeof(rep) - done, 0, 0, 0);
                if (w <= 0) break;
                done += (u32)w;
            }
            sc(SYS_FSYNC, out_fd, 0, 0, 0, 0, 0);
            close_fd(out_fd);
        }
    }
}
