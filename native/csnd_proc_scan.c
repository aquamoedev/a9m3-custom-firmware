/* CSND proc scan — enumerate /proc, report each pid's cmdline + module list.
 *
 * The menu UI does not render inside im.elf (its 138 modules include no gui
 * module), so the renderer lives in another process.  This worker walks
 * /proc with getdents64, reads /proc/<pid>/cmdline and /proc/<pid>/maps for
 * every pid, and writes a compact report: one block per pid with the cmdline
 * and the unique mapped .so/.elf paths.
 *
 * Freestanding AArch64, no libc, no TLS.
 */
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned long long u64;
typedef long long i64;
typedef unsigned char u8;

#define SYS_OPENAT    56
#define SYS_CLOSE     57
#define SYS_READ      63
#define SYS_WRITE     64
#define SYS_GETDENTS64 61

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

#define DEVICE_RESULT "/tmp/jiritsu/csnd-proc.result"

static u8 dent[8192];
static u8 line[4096];
static u8 out[1 << 20];
static u32 olen;

struct lrec { u64 ino, off; u16 reclen; u8 type; char name[]; };

static void emit(const u8 *s, u32 n) {
    for (u32 i = 0; i < n && olen < sizeof(out) - 1; i++) out[olen++] = s[i];
}
static void emit_str(const char *s) {
    while (*s && olen < sizeof(out) - 1) out[olen++] = (u8)*s++;
}
static u32 slen(const u8 *s, u32 cap) {
    u32 n = 0;
    while (n < cap && s[n]) n++;
    return n;
}
static int is_digits(const char *s, u32 n) {
    if (!n) return 0;
    for (u32 i = 0; i < n; i++) if (s[i] < '0' || s[i] > '9') return 0;
    return 1;
}
static u32 u32_to_str(u32 v, u8 *dst) {
    u8 tmp[12]; u32 n = 0;
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (u8)('0' + v % 10); v /= 10; }
    for (u32 i = 0; i < n; i++) dst[i] = tmp[n - 1 - i];
    return n;
}

static void scan_pid(u32 pid) {
    /* header: "\n== <pid> " + cmdline + " ==\n" */
    emit((const u8 *)"\n== ", 4);
    { u8 nb[12]; u32 n = u32_to_str(pid, nb); emit(nb, n); }
    emit((const u8 *)" ", 1);
    {   /* cmdline */
        u8 path[32] = "/proc/";
        u32 p = 6;
        { u8 nb[12]; u32 n = u32_to_str(pid, nb);
          for (u32 i = 0; i < n; i++) path[p++] = nb[i]; }
        static const char cc[] = "/cmdline";
        for (u32 i = 0; i < sizeof(cc) - 1; i++) path[p++] = cc[i];
        i64 fd = sc6(SYS_OPENAT, -100, (i64)path, 0, 0, 0, 0);
        if (fd >= 0) {
            u8 cb[256];
            i64 n = sc4(SYS_READ, fd, (i64)cb, 255, 0);
            sc4(SYS_CLOSE, fd, 0, 0, 0);
            if (n > 0) {
                /* replace NULs with spaces */
                for (i64 i = 0; i < n; i++) if (!cb[i]) cb[i] = ' ';
                emit(cb, (u32)n);
            }
        }
    }
    emit((const u8 *)" ==\n", 4);
    /* maps: emit only lines containing ".so" or ".elf" */
    u8 path[32] = "/proc/";
    u32 p = 6;
    { u8 nb[12]; u32 n = u32_to_str(pid, nb);
      for (u32 i = 0; i < n; i++) path[p++] = nb[i]; }
    static const char mc[] = "/maps";
    for (u32 i = 0; i < sizeof(mc) - 1; i++) path[p++] = mc[i];
    i64 fd = sc6(SYS_OPENAT, -100, (i64)path, 0, 0, 0, 0);
    if (fd < 0) { emit((const u8 *)"(no maps)\n", 10); return; }
    for (;;) {
        i64 n = sc4(SYS_READ, fd, (i64)line, sizeof(line) - 1, 0);
        if (n <= 0) break;
        line[n] = 0;
        /* process line by line */
        u32 i = 0;
        while (i < (u32)n) {
            u32 e = i;
            while (e < (u32)n && line[e] != '\n') e++;
            u32 len = e - i;
            /* find ".so" or ".elf" in the line */
            int hit = 0;
            for (u32 k = 0; k + 3 <= len; k++) {
                if (line[i+k] == '.' && line[i+k+1] == 's' && line[i+k+2] == 'o') { hit = 1; break; }
                if (line[i+k] == '.' && line[i+k+1] == 'e' && line[i+k+2] == 'l' && line[i+k+3] == 'f') { hit = 1; break; }
            }
            if (hit) { emit(line + i, len); emit((const u8 *)"\n", 1); }
            i = e + 1;
        }
    }
    sc4(SYS_CLOSE, fd, 0, 0, 0);
}

__attribute__((visibility("default"))) void _init(void) {
    olen = 0;
    emit_str("A9PROC1\n");
    i64 fd = sc6(SYS_OPENAT, -100,  (i64)"/proc", 0, 0, 0, 0);
    if (fd < 0) { emit_str("open /proc failed\n"); goto done; }
    for (;;) {
        i64 n = sc4(SYS_GETDENTS64, fd, (i64)dent, sizeof(dent), 0);
        if (n <= 0) break;
        i64 p = 0;
        while (p < n) {
            struct lrec *d = (struct lrec *)(dent + p);
            if (d->reclen == 0) break;
            u32 nl = slen((const u8 *)d->name, d->reclen - 8 - 2);
            if (is_digits(d->name, nl)) {
                /* parse pid */
                u32 pid = 0;
                for (u32 i = 0; i < nl; i++) pid = pid * 10 + (u32)(d->name[i] - '0');
                scan_pid(pid);
            }
            p += d->reclen;
        }
    }
    sc4(SYS_CLOSE, fd, 0, 0, 0);
done:
    {   /* single write */
        i64 ofd = sc6(SYS_OPENAT, -100, (i64)DEVICE_RESULT, 0x241, 0644, 0, 0);
        if (ofd >= 0) {
            u32 done = 0;
            while (done < olen) {
                i64 n = sc4(SYS_WRITE, ofd, (i64)(out + done), olen - done, 0);
                if (n <= 0) break;
                done += (u32)n;
            }
            sc4(SYS_CLOSE, ofd, 0, 0, 0);
        }
    }
}
