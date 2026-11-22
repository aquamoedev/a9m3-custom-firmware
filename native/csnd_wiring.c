/* CSND menu wiring trampoline — the .text-resident side of the custom shutter
 * sound menu (docs/03-custom-shutter-sound.md §5).
 *
 * Why .text: the battery-out boot experiment proved the running im.elf keeps
 * patched .text file pages but restores RELRO/writable data from the
 * /tmp_wbshd warm-boot image, so only code-path interception survives a cold
 * boot.  This module is pure code: every decision reads its arguments, every
 * side effect is a direct syscall, nothing depends on relocated data.
 *
 * The builder (build_csnd_wiring.py) compiles this file against a generated
 * csnd_wiring_cfg.h (the takeover keys read_backup_sweep.py identified on
 * hardware) and rewrites two call sites, each becoming a branch into a
 * generated stub that only marshals registers:
 *
 *   confirm site  — the Backup-store write wrapper call the framework reaches
 *                   when the user confirms a value on the takeover rows.  The
 *                   stub calls csnd_on_confirm(key, index); on "handled" it
 *                   returns the wrapper's success value without performing the
 *                   corrupting write, otherwise it tail-calls the original.
 *
 *   cursor site   — the row-highlight change.  The stub calls
 *                   csnd_on_cursor(key, index, entered) and always tail-calls
 *                   the original handler (observational hook).
 *
 * Freestanding AArch64, -mgeneral-regs-only, no libc, no TLS, no relocations:
 * PC-relative literal pool only, adrp-free. */

typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;
typedef unsigned char u8;

#define SYS_OPENAT   56
#define SYS_CLOSE    57
#define SYS_WRITE    64
#define SYS_RENAMEAT 276

#define AT_FDCWD -100
#define O_WRONLY 1
#define O_CREAT  0100
#define O_TRUNC  01000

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

static i64 wr_file(const char *path, const void *data, u32 bytes) {
    i64 fd = sc6(SYS_OPENAT, AT_FDCWD, (i64)path,
                 O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0);
    if (fd < 0) return fd;
    u32 done = 0;
    while (done < bytes) {
        i64 n = sc6(SYS_WRITE, fd, (i64)((const u8 *)data + done),
                    bytes - done, 0, 0, 0);
        if (n <= 0) { sc6(SYS_CLOSE, fd, 0, 0, 0, 0, 0); return n ? n : -5; }
        done += (u32)n;
    }
    sc6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    return 0;
}

/* Persist the selection atomically: full temp file, then rename over the live
 * name (sound_slots.py's contract).  A torn or failed write keeps the old
 * selection, which is exactly what a failed confirm should do. */
static i64 persist_selected(u32 value) {
    u8 le[4] = {(u8)value, (u8)(value >> 8), (u8)(value >> 16),
                (u8)(value >> 24)};
    i64 r = wr_file("/setting/csnd/selected.tmp", le, 4);
    if (r) return r;
    return sc6(SYS_RENAMEAT, AT_FDCWD, (i64)"/setting/csnd/selected.tmp",
               AT_FDCWD, (i64)"/setting/csnd/selected", 0, 0);
}

static i64 write_doorbell(u32 value) {
    u8 le[4] = {(u8)value, (u8)(value >> 8), (u8)(value >> 16),
                (u8)(value >> 24)};
    return wr_file("/tmp/csnd.preview", le, 4);
}

/* --- configuration, force-included by the builder --------------------------
 * PATCH_MANIFEST (build_csnd_wiring.py) defines:
 *   CSND_KEY_ROW6 / CSND_KEY_ROW7 — the (bank, key) words the Backup store
 *   uses for the two takeover rows' confirmed values; read_backup_sweep.py
 *   identifies them on hardware.  CSND_KEY_ROW7 == CSND_KEY_NONE marks a build
 *   whose sweep has not run: the handlers then always report "not mine", so a
 *   test build can never corrupt settings. */
#include PATCH_MANIFEST

#ifndef CSND_ROW6_OPTION_COUNT
#define CSND_ROW6_OPTION_COUNT 5
#endif
#ifndef CSND_ROW7_OPTION_COUNT
#define CSND_ROW7_OPTION_COUNT 2
#endif

/* Map a confirmed option index to the slot-store selection value.
 * Row 6 (自定义快门声音): index 0..4 = 关, A, B, C, D → selected 0, 1, 2, 3, 4.
 * Row 7 (导入快门声音):  its two entries are actions, not selections; the
 * confirm site must not persist them (returns 0 → the stub tail-calls the
 * original so the framework keeps its own sub-page behaviour). */
static int selection_for(u32 key, u32 index, u32 *out) {
    if (key == CSND_KEY_ROW6) {
        if (index >= CSND_ROW6_OPTION_COUNT) return 0;
        *out = index;
        return 1;
    }
    return 0;                       /* row 7: actions, handled by the framework */
}

/* Called from the generated confirm-site stub.  Returns 1 when the trampoline
 * handled the write (the stub then returns the wrapper's success value
 * without performing it), 0 when the stub must tail-call the original.
 *
 * v1 preview semantics (docs/03 §5.4): the cursor highlight lives in gui.so,
 * which is not in our hands, so the audition fires on CONFIRM instead — the
 * doorbell carries the new slot (1..4) and the consumer switches the
 * registered sound to it; 关 clears the doorbell so no stale audition
 * survives its selection. */
int csnd_on_confirm(u32 key, u32 index) {
    u32 value;
    if (!selection_for(key, index, &value)) return 0;
    if (persist_selected(value)) return 0;   /* persist failed: let the
                                                original write happen */
    write_doorbell(value == 0 ? 0xFFFFFFFFU : value);
    return 1;
}

/* Called from the generated cursor-site stub: the highlight moved over an
 * option (entered != 0) or left the takeover rows (entered == 0, key 0).
 * Only option indexes 1..4 of row 6 audition; everything else restores the
 * stored selection (doorbell 0xFFFFFFFF tells the consumer to re-read the
 * selected file).  The cursor hook never blocks the original handler. */
void csnd_on_cursor(u32 key, u32 index, int entered) {
    u32 doorbell = 0xFFFFFFFFU;
    if (entered && key == CSND_KEY_ROW6 && index >= 1 &&
        index < CSND_ROW6_OPTION_COUNT)
        doorbell = index;
    write_doorbell(doorbell);
}

/* Unit-test surface: the takeover keys as this build sees them. */
u32 csnd_key_row6(void) { return CSND_KEY_ROW6; }
u32 csnd_key_row7(void) { return CSND_KEY_ROW7; }

/* nativebuild requires a DT_INIT constructor; the trampoline module carries
 * no boot-time work (it is only ever entered through its call sites), so the
 * constructor is deliberately empty. */
__attribute__((visibility("default"))) void _init(void) {}
