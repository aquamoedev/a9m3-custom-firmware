/* CSND WBI marker worker — read/flip the warm-boot marker on /dev/nflasha5.
 *
 * The A9M3 restores the running system image (including appFw's RELRO data
 * pages, where the whole menu structure lives) from the warm-boot image on
 * nflasha5.  The partition's first four bytes are the generation marker:
 * the factory image ships "WBI2" and the boot only restores the stored image
 * while the marker matches.  Bumping the stored marker to "WBI3" makes the
 * next boot abandon the stale snapshot and load appFw fresh from the files —
 * the same mechanism the A7M4 custom-firmware project uses on its nflasha5
 * (a7m4/firmware.py: require(b"WBI2") then write b"WBI3").
 *
 * Two builds come from this one source:
 *   CSND_WBI_WRITE 0  verify-only: read and report the marker, change nothing
 *   CSND_WBI_WRITE 1  flip: require "WBI2", write "WBI3" at offset 0, verify
 *
 * The worker touches ONLY bytes 0..3 of the partition.  Everything else on
 * nflasha5 (the 1227 per-DRAM-address snapshot files) is left untouched.
 * Freestanding AArch64, no libc, no TLS.
 */
typedef unsigned int u32;
typedef long long i64;
typedef unsigned char u8;

#define SYS_OPENAT   56
#define SYS_CLOSE    57
#define SYS_PWRITE64 68
#define SYS_FSYNC    82

#define AT_FDCWD -100
#define O_RDONLY 0
#define O_WRONLY 1

#ifndef CSND_WBI_WRITE
#define CSND_WBI_WRITE 0
#endif

/* the builder's generated header overrides CSND_WBI_WRITE per variant */
#include PATCH_MANIFEST

static i64 sc6(i64 no, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x0 __asm__("x0") = a, x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c, x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e, x5 __asm__("x5") = f;
    register i64 x8 __asm__("x8") = no;
    __asm__ volatile("svc 0" : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory", "cc");
    return x0;
}

#define DEVICE    "/dev/nflasha5"
#define RESULT    "/tmp/jiritsu/csnd-wbi.result"

struct Report {
    u8 magic[8];              /* "A9WBIM1" */
    u32 version, mode;        /* mode: 0 verify-only, 1 flip */
    i64 status;               /* 0 ok; negative = the failing step */
    u32 have;                 /* bytes successfully read from offset 0 */
    u8 before[8];             /* the partition's first 8 bytes */
    u8 after[8];              /* the first 8 bytes after the write attempt */
    i64 write_status;         /* pwrite result (mode 1 only, else 0) */
    i64 verify_status;        /* re-read result (mode 1 only, else 0) */
    i64 euid, pid;
};

static struct Report report;

static void close_fd(i64 fd) {
    if (fd >= 0) sc6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
}

__attribute__((visibility("default"))) void _init(void) {
    static const u8 magic[8] = {'A','9','W','B','I','M','1','2'};
    for (u32 i = 0; i < 8; i++) report.magic[i] = magic[i];
    report.version = 1;
    report.mode = CSND_WBI_WRITE;
    report.euid = sc6(175, 0, 0, 0, 0, 0, 0);
    report.pid = sc6(172, 0, 0, 0, 0, 0, 0);
    sc6(35, -100, (i64)RESULT, 0, 0, 0, 0);          /* unlink stale result */

    static const u8 wbi2[4] = {'W','B','I','2'};
    static const u8 wbi3[4] = {'W','B','I','3'};

    i64 fd = sc6(SYS_OPENAT, AT_FDCWD, (i64)DEVICE, O_RDONLY, 0, 0, 0);
    if (fd < 0) { report.status = fd; goto persist; }
    i64 n = 0;
    while (report.have < 8) {
        n = sc6(63, fd, (i64)(report.before + report.have),
                8 - report.have, 0, 0, 0);
        if (n == -4) continue;
        if (n <= 0) break;
        report.have += (u32)n;
    }
    close_fd(fd);
    if (report.have != 8) { report.status = -21; goto persist; }

    int marker_ok = 1;
    for (u32 i = 0; i < 4; i++)
        if (report.before[i] != wbi2[i]) marker_ok = 0;

    if (!CSND_WBI_WRITE) {
        report.status = marker_ok ? 0 : -40;   /* verify-only: report only */
        goto persist;
    }
    if (!marker_ok) { report.status = -40; goto persist; }

    fd = sc6(SYS_OPENAT, AT_FDCWD, (i64)DEVICE, O_WRONLY, 0, 0, 0);
    if (fd < 0) { report.status = fd; goto persist; }
    report.write_status = sc6(SYS_PWRITE64, fd, (i64)wbi3, 4, 0, 0, 0);
    sc6(SYS_FSYNC, fd, 0, 0, 0, 0, 0);
    close_fd(fd);
    if (report.write_status != 4) { report.status = -41; goto persist; }

    fd = sc6(SYS_OPENAT, AT_FDCWD, (i64)DEVICE, O_RDONLY, 0, 0, 0);
    if (fd < 0) { report.status = fd; goto persist; }
    i64 m = 0;
    while (m < 8) {
        i64 r = sc6(63, fd, (i64)(report.after + m), 8 - m, 0, 0, 0);
        if (r == -4) continue;
        if (r <= 0) { close_fd(fd); report.status = -42; goto persist; }
        m += (u32)r;
    }
    close_fd(fd);
    for (u32 i = 0; i < 4; i++)
        if (report.after[i] != wbi3[i]) { report.status = -43; goto persist; }
    report.status = 0;

persist:
    i64 fd2 = sc6(SYS_OPENAT, AT_FDCWD, (i64)RESULT,
                  O_WRONLY | 0x40 | 0x200, 0644, 0, 0);
    if (fd2 >= 0) {
        u32 done = 0;
        while (done < sizeof(report)) {
            i64 n = sc6(64, fd2, (i64)((u8 *)&report + done),
                        sizeof(report) - done, 0, 0, 0);
            if (n <= 0) break;
            done += (u32)n;
        }
        sc6(82, fd2, 0, 0, 0, 0, 0);
        sc6(SYS_CLOSE, fd2, 0, 0, 0, 0, 0);
    }
}
