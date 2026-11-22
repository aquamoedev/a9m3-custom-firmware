/* CSND maps dump — read /proc/self/maps from inside appFw (im.elf).
 *
 * The worker is loaded by the jiritsu mechanism into the process that hosts
 * appFw.so, so /proc/self/maps IS the host process's module list.  The full
 * text is written to the result file so the module paths and load bases
 * (gui.so and friends) can be pulled for renderer-side analysis.
 *
 * Freestanding AArch64, no libc, no TLS.
 */
typedef unsigned int u32;
typedef long long i64;
typedef unsigned char u8;

#define SYS_OPENAT 56
#define SYS_CLOSE  57
#define SYS_READ   63
#define SYS_WRITE  64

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
static i64 sc4(i64 no, i64 a, i64 b, i64 c, i64 d) {
    return sc6(no, a, b, c, d, 0, 0);
}

#define DEVICE_RESULT "/tmp/jiritsu/csnd-maps.result"
#define BUFSZ 262144

static u8 buf[BUFSZ];
static u8 out[BUFSZ];

__attribute__((visibility("default"))) void _init(void) {
    i64 fd = sc6(SYS_OPENAT, -100, (i64)"/proc/self/maps", 0, 0, 0, 0);
    u32 len = 0;
    if (fd >= 0) {
        while (len < BUFSZ) {
            i64 n = sc4(SYS_READ, fd, (i64)(buf + len), BUFSZ - len, 0);
            if (n <= 0) break;
            len += (u32)n;
        }
        sc4(SYS_CLOSE, fd, 0, 0, 0);
    }
    /* report = magic + u32 len + text */
    out[0] = 'A'; out[1] = '9'; out[2] = 'M'; out[3] = 'P';
    out[4] = 'S'; out[5] = '1'; out[6] = 0; out[7] = 0;
    out[8] = (u8)(len & 0xff); out[9] = (u8)((len >> 8) & 0xff);
    out[10] = (u8)((len >> 16) & 0xff); out[11] = (u8)((len >> 24) & 0xff);
    for (u32 i = 0; i < len && 12 + i < BUFSZ; i++) out[12 + i] = buf[i];
    u32 total = 12 + len;
    i64 ofd = sc6(SYS_OPENAT, -100, (i64)DEVICE_RESULT, 0x241, 0644, 0, 0);
    if (ofd >= 0) {
        u32 done = 0;
        while (done < total) {
            i64 n = sc4(SYS_WRITE, ofd, (i64)(out + done), total - done, 0);
            if (n <= 0) break;
            done += (u32)n;
        }
        sc4(SYS_CLOSE, ofd, 0, 0, 0);
    }
}
