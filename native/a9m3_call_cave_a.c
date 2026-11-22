/* Call cave A in the live process, exactly as the loader would at boot.
 *
 * Every other test so far has been indirect: the emulator (offline) and the
 * site-patch probe (which re-implemented cave A's mprotect/store sequence by
 * hand).  This one runs the shipped cave A itself, through a function pointer,
 * inside the process whose mapping contains appFw -- the same process the
 * loader would be initialising at boot.
 *
 * Reading the result afterwards answers the remaining questions at once:
 *   - did cave A return at all (a fault would not reach the report),
 *   - did the call into 0x18f96c4 work from this context,
 *   - did the word at 0x324f6e4 end up as cave B's branch,
 *   - did /tmp/a9stub.patch appear with value 4.
 *
 * The call site is left patched, which is what a boot would leave behind: the
 * next sound-kind registration goes through cave B and loads the hook.
 */
typedef unsigned long u64;
typedef unsigned int u32;
typedef long i64;
typedef unsigned char u8;
typedef unsigned short u16;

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

struct Report {
    u8 magic[8];
    u32 version, reserved;
    i64 status, euid, pid, cleanup;
    u64 base;
    u32 site_before, site_after;
    i64 cave_ret;
    i64 patch_bytes, patch_value;
    i64 dlopen_bytes;
};

static struct Report report;
static u8 maps[262144];

static int find_base(u32 len, u64 *base) {
    const char *suffix = "/appFw.so";
    for (u32 i = 0; i + 9 < len; i++) {
        if (maps[i] != '/') continue;
        u32 j = 0;
        while (suffix[j]) {
            if (i + j >= len || maps[i + j] != (u8)suffix[j]) break;
            j++;
        }
        if (suffix[j]) continue;
        u32 s = i;
        while (s && maps[s - 1] != '\n') s--;
        u64 start = 0, offset = 0;
        u32 k = s, fields = 0;
        while (k < len && maps[k] != '\n') {
            while (k < len && maps[k] == ' ') k++;
            u32 begin = k;
            while (k < len && maps[k] != ' ') k++;
            fields++;
            if (fields == 1) {
                for (u32 z = begin; z < k && maps[z] != '-'; z++) {
                    u8 c = maps[z];
                    u32 v = (c >= '0' && c <= '9') ? c - '0'
                          : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : 0xff;
                    if (v == 0xff) return 0;
                    start = (start << 4) | v;
                }
            } else if (fields == 3) {
                for (u32 z = begin; z < k; z++) {
                    u8 c = maps[z];
                    u32 v = (c >= '0' && c <= '9') ? c - '0'
                          : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : 0xff;
                    if (v == 0xff) return 0;
                    offset = (offset << 4) | v;
                }
                break;
            }
        }
        if (offset) continue;
        *base = start;
        return 1;
    }
    return 0;
}

__attribute__((visibility("default"))) void _init(void) {
    for (u32 i = 0; i < 8; i++) report.magic[i] = ((const u8 *)"A9CALA01")[i];
    report.version = 1;
    report.euid = sc(175, 0, 0, 0, 0, 0, 0);
    report.pid = sc(172, 0, 0, 0, 0, 0, 0);
    report.cleanup = 0;
    report.patch_value = -1;
    report.dlopen_bytes = -1;

    i64 fd = sc(56, -100, (i64)"/proc/self/maps", 0, 0, 0, 0);
    if (fd < 0) { report.status = fd; goto out; }
    u32 len = 0;
    while (len < sizeof(maps)) {
        i64 n = sc(63, fd, (i64)(maps + len), sizeof(maps) - len, 0, 0, 0);
        if (n <= 0) break;
        len += (u32)n;
    }
    sc(57, fd, 0, 0, 0, 0, 0);
    if (!find_base(len, &report.base)) { report.status = -2; goto out; }

    volatile u32 *site = (volatile u32 *)(report.base + 0x324F6E4UL);
    report.site_before = *site;

    typedef i64 (*Cave)(void);
    Cave cave = (Cave)(report.base + 0x3A01180UL);
    report.cave_ret = cave();

    report.site_after = *site;

    u8 buffer[32];
    report.patch_bytes = sc(56, -100, (i64)"/tmp/a9stub.patch", 0, 0, 0, 0);
    if (report.patch_bytes >= 0) {
        i64 n = sc(63, report.patch_bytes, (i64)buffer, 4, 0, 0, 0);
        if (n == 4)
            report.patch_value = buffer[0] | (buffer[1] << 8) |
                                 (buffer[2] << 16) | ((u32)buffer[3] << 24);
        sc(57, report.patch_bytes, 0, 0, 0, 0, 0);
    }
    report.dlopen_bytes = sc(56, -100, (i64)"/tmp/a9stub.dlopen", 0, 0, 0, 0);
    if (report.dlopen_bytes >= 0) sc(57, report.dlopen_bytes, 0, 0, 0, 0, 0);
    report.status = 0;
out:
    fd = sc(56, -100, (i64)"/tmp/jiritsu/a9cala.result", 0x241, 0644, 0, 0);
    if (fd >= 0) {
        sc(64, fd, (i64)&report, sizeof(report), 0, 0, 0);
        sc(82, fd, 0, 0, 0, 0, 0);
        sc(57, fd, 0, 0, 0, 0, 0);
    }
}
