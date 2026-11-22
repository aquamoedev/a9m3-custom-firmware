/* CSND memchain — runtime pointer-chain discovery for the menu record region.
 *
 * The screen-record array (appFw +0x49B2270, 15 records x 0x238) has no
 * static references in the file: the framework reaches it through runtime
 * objects.  This worker (running inside appFw/im.elf) scans the process's
 * readable memory for pointers into the record window, then scans again for
 * pointers to those holders — up to three hops — and reports the chain plus
 * the mapping each node lives in.  The host tool maps holder VAs back to
 * structures; roots reachable from code close the loop.
 *
 * Freestanding AArch64, no libc, no TLS.
 */
typedef int i32;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;
typedef unsigned char u8;

#define SYS_OPENAT   56
#define SYS_CLOSE    57
#define SYS_READ     63
#define SYS_WRITE    64
#define SYS_LSEEK    62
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

#define DEVICE_RESULT "/tmp/jiritsu/csnd-memchain.result"
#define MAPS_CAP (128 * 1024)
#define MAXHIT 128
#define CHUNK (1024 * 1024)

static u8 maps[MAPS_CAP];
static u32 maps_len;
static u8 chunk[CHUNK];

struct Mapping {
    u64 start, end;
    u8 perms;
    u64 offset;
    u8 path[96];
    u32 path_len;
};
static struct Mapping maps_v[1500];
static u32 maps_n;
static u64 fw_base;

struct Hit { u64 holder, value; u32 map_idx; };
static struct Hit hop1[MAXHIT], hop2[MAXHIT], hop3[MAXHIT];
static u32 n1, n2, n3;

struct Report {
    u8 magic[8];              /* "A9CHAIN1" */
    u32 version, reserved;
    u64 fw_base;
    u64 win_lo, win_hi;
    u32 maps_n, n1, n2, n3;
    struct Hit h1[MAXHIT], h2[MAXHIT], h3[MAXHIT];
};

static struct Report report;

static u32 hexval(u8 c) {
    if (c >= '0' && c <= '9') return (u32)(c - '0');
    if (c >= 'a' && c <= 'f') return (u32)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (u32)(c - 'A' + 10);
    return 0xffffffffU;
}

static void parse_maps(void) {
    u32 i = 0;
    while (i < maps_len && maps_n < 1500) {
        /* line: start-end perms offset ... path? */
        u64 start = 0, end = 0, offset = 0;
        u32 digits = 0;
        while (i < maps_len && hexval(maps[i]) != 0xffffffffU) {
            start = start * 16 + hexval(maps[i]); i++; digits++;
        }
        if (!digits) { while (i < maps_len && maps[i] != '\n') i++; if (i < maps_len) i++; continue; }
        if (i >= maps_len || maps[i] != '-') { while (i < maps_len && maps[i] != '\n') i++; if (i < maps_len) i++; continue; }
        i++;
        while (i < maps_len && hexval(maps[i]) != 0xffffffffU) { end = end * 16 + hexval(maps[i]); i++; }
        if (i >= maps_len || maps[i] != ' ') { while (i < maps_len && maps[i] != '\n') i++; if (i < maps_len) i++; continue; }
        i++;
        u8 r = 0, w = 0, x = 0;
        if (i < maps_len) { r = maps[i] == 'r'; w = maps[i+1] == 'w'; x = maps[i+2] == 'x'; }
        while (i < maps_len && maps[i] != ' ') i++;
        i++;
        while (i < maps_len && hexval(maps[i]) != 0xffffffffU) { offset = offset * 16 + hexval(maps[i]); i++; }
        while (i < maps_len && maps[i] != '\n') {
            /* remember the path tail: keep last non-space token start */
            i++;
        }
        /* re-scan the line backwards for the path */
        u32 line_end = i;
        u32 ls = i;
        while (ls > 0 && maps[ls-1] != '\n') ls--;
        /* find " /" from the end */
        u32 k = line_end;
        u32 pstart = 0, plen = 0;
        while (k > ls) {
            if (maps[k] == '/' ) { pstart = k; break; }
            k--;
        }
        if (pstart) {
            u32 e2 = pstart;
            while (e2 < line_end && maps[e2] != '\n') e2++;
            plen = e2 - pstart;
            if (plen > 95) plen = 95;
        }
        struct Mapping *m = &maps_v[maps_n++];
        m->start = start; m->end = end; m->offset = offset;
        m->perms = (u8)((r ? 4 : 0) | (w ? 2 : 0) | (x ? 1 : 0));
        m->path_len = plen;
        for (u32 z = 0; z < plen; z++) m->path[z] = maps[pstart + z];
        i = line_end + 1;
    }
}

static int in_window(u64 v) {
    return v >= report.win_lo && v < report.win_hi;
}

/* scan one mapping for qwords whose value is in [lo,hi); record hits */
static void scan_mapping(u32 mi, u64 lo, u64 hi, struct Hit *hits, u32 *nh, u32 cap) {
    struct Mapping *m = &maps_v[mi];
    if (!(m->perms & 4)) return;                       /* need readable */
    i64 fd = sc6(SYS_OPENAT, -100, (i64)"/proc/self/mem", 0, 0, 0, 0);
    if (fd < 0) return;
    u64 addr = m->start;
    while (addr < m->end && *nh < cap) {
        u64 want = m->end - addr;
        if (want > CHUNK) want = CHUNK;
        i64 n = sc4(63, fd, (i64)chunk, (i32)want, (i64)addr);   /* pread */
        if (n <= 0) { addr += CHUNK; continue; }
        for (i64 off = 0; off + 8 <= n && *nh < cap; off += 8) {
            u64 v;
            u8 *p = chunk + off;
            v = ((u64)p[0]) | ((u64)p[1] << 8) | ((u64)p[2] << 16) | ((u64)p[3] << 24)
              | ((u64)p[4] << 32) | ((u64)p[5] << 40) | ((u64)p[6] << 48) | ((u64)p[7] << 56);
            if (v >= lo && v < hi) {
                hits[*nh].holder = addr + (u64)off;
                hits[*nh].value = v;
                hits[*nh].map_idx = mi;
                (*nh)++;
                if (*nh >= cap) break;
            }
        }
        addr += (u64)n;
    }
    sc4(SYS_CLOSE, fd, 0, 0, 0);
}

__attribute__((visibility("default"))) void _init(void) {
    for (u32 i = 0; i < 8; i++) report.magic[i] = (u8)("A9CHAIN1"[i]);
    report.version = 1;

    /* read /proc/self/maps */
    i64 fd = sc6(SYS_OPENAT, -100, (i64)"/proc/self/maps", 0, 0, 0, 0);
    if (fd >= 0) {
        while (maps_len + 4096 <= MAPS_CAP) {
            i64 n = sc4(SYS_READ, fd, (i64)(maps + maps_len), 4096, 0);
            if (n <= 0) break;
            maps_len += (u32)n;
        }
        sc4(SYS_CLOSE, fd, 0, 0, 0);
    }
    parse_maps();

    /* appFw base: first mapping of /usr/lib/appFw.so */
    for (u32 i = 0; i < maps_n && !fw_base; i++) {
        u32 pl = maps_v[i].path_len;
        if (pl >= 8 && maps_v[i].offset == 0) {
            u8 *p = maps_v[i].path;
            /* ends with "appFw.so"? */
            static const char suffix[] = "appFw.so";
            if (pl >= 8) {
                u32 ok = 1;
                for (u32 z = 0; z < 8; z++)
                    if (p[pl - 8 + z] != (u8)suffix[z]) ok = 0;
                if (ok) fw_base = maps_v[i].start;
            }
        }
    }
    report.fw_base = fw_base;
    report.win_lo = fw_base + 0x49B2270ULL;
    report.win_hi = fw_base + 0x49B4428ULL;
    report.maps_n = maps_n;

    if (!fw_base) goto persist;

    /* hop 1: pointers into the record window */
    for (u32 mi = 0; mi < maps_n && n1 < MAXHIT; mi++)
        scan_mapping(mi, report.win_lo, report.win_hi, hop1, &n1, MAXHIT);
    report.n1 = n1;
    for (u32 i = 0; i < n1 && i < MAXHIT; i++) report.h1[i] = hop1[i];

    /* hop 2: pointers to hop-1 holders */
    for (u32 i = 0; i < n1 && i < 16; i++) {
        u64 lo = hop1[i].holder, hi = hop1[i].holder + 8;
        for (u32 mi = 0; mi < maps_n && n2 < MAXHIT; mi++)
            scan_mapping(mi, lo, hi, hop2, &n2, MAXHIT);
    }
    report.n2 = n2;
    for (u32 i = 0; i < n2 && i < MAXHIT; i++) report.h2[i] = hop2[i];

    /* hop 3: pointers to hop-2 holders */
    for (u32 i = 0; i < n2 && i < 16; i++) {
        u64 lo = hop2[i].holder, hi = hop2[i].holder + 8;
        for (u32 mi = 0; mi < maps_n && n3 < MAXHIT; mi++)
            scan_mapping(mi, lo, hi, hop3, &n3, MAXHIT);
    }
    report.n3 = n3;
    for (u32 i = 0; i < n3 && i < MAXHIT; i++) report.h3[i] = hop3[i];

persist:
    {   i64 ofd = sc6(SYS_OPENAT, -100, (i64)DEVICE_RESULT, 0x241, 0644, 0, 0);
        if (ofd >= 0) {
            u32 done = 0, total = sizeof(report);
            while (done < total) {
                i64 n = sc4(SYS_WRITE, ofd, (i64)((u8 *)&report + done), total - done, 0);
                if (n <= 0) break;
                done += (u32)n;
            }
            sc4(SYS_CLOSE, ofd, 0, 0, 0);
        }
    }
}
