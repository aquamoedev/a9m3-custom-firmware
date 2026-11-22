/* Sync and reboot the AP so the next appFw load is a clean one.
 *
 * The camera's AP is Linux; appFw.so is mapped by the main application, so a
 * restart is the only way to re-run its .init_array.  sync() first: /usr is
 * mounted read-only by the time this runs, but /setting may hold pending
 * writes and an unclean restart is not worth the risk.
 *
 * The plugin writes a result file AFTER the sync and BEFORE the reboot, so a
 * successful restart leaves evidence that the request was made.
 */
typedef unsigned long u64;
typedef unsigned int u32;
typedef long i64;
typedef unsigned char u8;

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
    i64 sync_status, reboot_status, euid, pid, cleanup;
};

__attribute__((visibility("default"))) void _init(void) {
    struct Report r;
    for (u32 i = 0; i < 8; i++) r.magic[i] = ((const u8 *)"A9REBT01")[i];
    r.version = 1;
    r.reserved = 0;
    r.euid = sc(175, 0, 0, 0, 0, 0, 0);
    r.pid = sc(172, 0, 0, 0, 0, 0, 0);
    r.cleanup = sc(35, -100, (i64)"/tmp/jiritsu/libJit.so", 0, 0, 0, 0);

    r.sync_status = sc(81, 0, 0, 0, 0, 0, 0);      /* sync() */

    i64 fd = sc(56, -100, (i64)"/tmp/jiritsu/a9reboot.result", 0x241, 0644, 0, 0);
    if (fd >= 0) {
        sc(64, fd, (i64)&r, sizeof(r), 0, 0, 0);
        sc(82, fd, 0, 0, 0, 0, 0);
        sc(57, fd, 0, 0, 0, 0, 0);
    }

    /* LINUX_REBOOT_MAGIC1, MAGIC2, CMD_RESTART */
    r.reboot_status = sc(142, 0xfee1dead, 672274793, 0x01234567, 0, 0, 0);
}
