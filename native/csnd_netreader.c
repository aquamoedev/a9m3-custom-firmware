/* Is the file the app mapped the same file we write?
 *
 * The live mapping shows our cave bytes but the original relocation results,
 * which is what a copy-on-write image of an older file looks like.  Before
 * calling that "the process predates the patch", rule out the other
 * explanation: that /usr is a different mount inside the app's namespace, so
 * the path we write and the path it maps are two different files.
 *
 * Reporting:
 *   - st_dev/st_ino/mtime of /usr/lib/appFw.so
 *   - st_dev/st_ino of /proc/self/map_files/<the offset-0 mapping>
 *   - mountinfo lines that mention /usr, /, or appFw (device, root, options)
 *   - the same two words read through map_files (the kernel's file handle)
 */
typedef unsigned long u64;
typedef unsigned int u32;
typedef long i64;
typedef unsigned char u8;
typedef unsigned short u16;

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
#define sc(no, a, b, c, d, e, f) sc6(no, a, b, c, d, e, f)

#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT  0100
#define O_TRUNC  01000
#define NLINE 8
#define LINELEN 120

struct Stat {
    u64 dev, ino;
    u32 mode, nlink, uid, gid;
    u64 rdev, pad1;
    i64 size;
    u32 blksize, pad2;
    i64 blocks;
    i64 atime_s, atime_ns, mtime_s, mtime_ns, ctime_s, ctime_ns;
    i64 r0, r1;
};

struct Report {
    u8 magic[8];
    u32 version, status;
    i64 euid, pid, cleanup;
    i64 uptime_text;
    u64 base, map_start, map_end;
    i64 path_err, path_dev, path_ino, path_mtime, path_size;
    i64 mf_err, mf_dev, mf_ino;
    u64 mf_addend, mf_cave;
    u64 live_addend, live_cave;
    i64 lines;
    char line[NLINE][LINELEN];
};

static struct Report report;
static char buf[262144];
static char p[128];

static i64 open_ro(const char *q) {
    return sc(56, -100, (i64)q, O_RDONLY, 0, 0, 0);
}

static i64 slurp_all(const char *q, char *out, i64 cap) {
    i64 fd = open_ro(q);
    if (fd < 0) return fd;
    i64 total = 0;
    while (total < cap - 1) {
        i64 n = sc(63, fd, (i64)(out + total), cap - 1 - total, 0, 0, 0);
        if (n <= 0) break;
        total += n;
    }
    out[total] = 0;
    sc(57, fd, 0, 0, 0, 0, 0);
    return total;
}

static i64 ends_with(const char *s, i64 len, const char *suf) {
    i64 n = 0;
    while (suf[n]) n++;
    if (len < n) return 0;
    for (i64 i = 0; i < n; i++)
        if (s[len - n + i] != suf[i]) return 0;
    return 1;
}

static i64 contains(const char *s, i64 len, const char *needle) {
    i64 m = 0;
    while (needle[m]) m++;
    for (i64 i = 0; i + m <= len; i++) {
        i64 k = 0;
        while (k < m && s[i + k] == needle[k]) k++;
        if (k == m) return 1;
    }
    return 0;
}

static i64 parse_hex(const char *s, i64 len) {
    i64 v = 0;
    for (i64 i = 0; i < len; i++) {
        char c = s[i];
        int d = (c >= '0' && c <= '9') ? c - '0'
              : (c >= 'a' && c <= 'f') ? c - 'a' + 10
              : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
        if (d < 0) break;
        v = (v << 4) | d;
    }
    return v;
}

__attribute__((visibility("default"))) void _init(void) {
    for (u32 i = 0; i < 8; i++) report.magic[i] = ((const u8 *)"A9MOUNT")[i];
    report.version = 1;
    report.status = 0;
    report.euid = sc(175, 0, 0, 0, 0, 0, 0);
    report.pid = sc(172, 0, 0, 0, 0, 0, 0);
    report.cleanup = sc(35, -100, (i64)"/tmp/jiritsu/libJit.so", 0, 0, 0, 0);
    sc(35, -100, (i64)"/tmp/jiritsu/a9mount.result", 0, 0, 0, 0);
    for (i64 i = 0; i < NLINE; i++)
        for (i64 k = 0; k < LINELEN; k++) report.line[i][k] = 0;

    report.uptime_text = -1;
    i64 n = slurp_all("/proc/net/tcp", buf, sizeof(buf));
    if (n > 0) {
        i64 v = 0, i = 0;
        while (i < n && buf[i] >= '0' && buf[i] <= '9') v = v * 10 + (buf[i++] - '0');
        report.uptime_text = v;
    }

    report.path_err = -1;
    report.path_dev = report.path_ino = report.path_mtime = report.path_size = -1;
    {
        struct Stat st;
        report.path_err = sc(79, -100, (i64)"/usr/lib/appFw.so", (i64)&st, 0, 0, 0);
        if (report.path_err == 0) {
            report.path_dev = (i64)st.dev;
            report.path_ino = (i64)st.ino;
            report.path_mtime = st.mtime_s;
            report.path_size = st.size;
        }
    }

    report.base = 0;
    report.map_start = report.map_end = 0;
    n = slurp_all("/dev/null", buf, sizeof(buf));
    if (n > 0) {
        i64 line = 0;
        while (line < n) {
            i64 end = line;
            while (end < n && buf[end] != '\n') end++;
            if (ends_with(buf + line, end - line, "/appFw.so")) {
                i64 dash = line;
                while (dash < end && buf[dash] != '-') dash++;
                i64 f = dash + 1;
                while (f < end && buf[f] != ' ') f++;
                while (f < end && buf[f] == ' ') f++;
                i64 os = f;
                while (f < end && buf[f] != ' ') f++;
                if (parse_hex(buf + os, f - os) == 0) {
                    report.base = parse_hex(buf + line, dash - line);
                    report.map_start = report.base & ~0x1fUL;
                    report.map_end = report.base + 0x1000;   /* range only */
                }
            }
            line = end + 1;
        }
    }
    if (!report.base) {
        report.status = -2;
        goto out;
    }

    report.mf_err = -1;
    report.mf_dev = report.mf_ino = -1;
    report.mf_addend = report.mf_cave = 0;
    {
        /* /proc/self/map_files/<start>-<end> of the first mapping: the range
         * has to match a real entry, so use the exact line.  Start and end of
         * the offset-0 map is base and the next line's start; approximate the
         * end by the segment size from the program header, which we cannot
         * read here, so scan maps again for the exact pair. */
        u64 start = 0, stop = 0;
        i64 line = 0;
        while (line < n) {
            i64 end = line;
            while (end < n && buf[end] != '\n') end++;
            if (ends_with(buf + line, end - line, "/appFw.so")) {
                i64 dash = line;
                while (dash < end && buf[dash] != '-') dash++;
                i64 f = dash + 1;
                while (f < end && buf[f] != ' ') f++;
                while (f < end && buf[f] == ' ') f++;
                i64 os = f;
                while (f < end && buf[f] != ' ') f++;
                if (parse_hex(buf + os, f - os) == 0) {
                    start = parse_hex(buf + line, dash - line);
                    stop = parse_hex(buf + dash + 1, end - dash - 1);
                    break;
                }
            }
            line = end + 1;
        }
        report.map_start = start;
        report.map_end = stop;
        char *q = p;
        const char *pre = "/proc/self/map_files/";
        for (i64 z = 0; pre[z]; z++) *q++ = pre[z];
        for (i64 sh = 60; sh >= 0; sh -= 4) *q++ = "0123456789abcdef"[(start >> sh) & 0xf];
        *q++ = '-';
        for (i64 sh = 60; sh >= 0; sh -= 4) *q++ = "0123456789abcdef"[(stop >> sh) & 0xf];
        *q = 0;

        struct Stat st;
        report.mf_err = sc(79, -100, (i64)p, (i64)&st, 0, 0, 0);
        if (report.mf_err == 0) {
            report.mf_dev = (i64)st.dev;
            report.mf_ino = (i64)st.ino;
        }
        i64 fd = open_ro(p);
        if (fd >= 0) {
            sc(67, fd, (i64)&report.mf_addend, 8, 0x113A8, 0, 0);
            sc(67, fd, (i64)&report.mf_cave, 8, 0x3A01180, 0, 0);
            sc(57, fd, 0, 0, 0, 0, 0);
        }
    }

    report.live_addend = *(volatile u64 *)(report.base + 0x113A8UL);
    report.live_cave = *(volatile u64 *)(report.base + 0x3A01180UL);

    n = slurp_all("/dev/null", buf, sizeof(buf));
    report.lines = 0;
    if (n > 0) {
        i64 line = 0;
        while (line < n && report.lines < NLINE) {
            i64 end = line;
            while (end < n && buf[end] != '\n') end++;
            i64 len = end - line;
            if (contains(buf + line, len, " /usr") ||
                contains(buf + line, len, "appFw") ||
                contains(buf + line, len, " / ")) {
                i64 k = len < LINELEN - 1 ? len : LINELEN - 1;
                for (i64 z = 0; z < k; z++) report.line[report.lines][z] = buf[line + z];
                report.line[report.lines][k] = 0;
                report.lines++;
            }
            line = end + 1;
        }
    }

out:
    n = sc(56, -100, (i64)"/tmp/jiritsu/a9mount.result", O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0);
    if (n >= 0) {
        sc(64, n, (i64)&report, sizeof(report), 0, 0, 0);
        sc(82, n, 0, 0, 0, 0, 0);
        sc(57, n, 0, 0, 0, 0, 0);
    }
}
