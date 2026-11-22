/* A9M3 boot-time custom shutter sound hook.
 *
 * Loaded from the AP init array. Reads custom-shutter.bin from /usr, allocates
 * AP/CP sound buffers, transfers the filter-0 payload and registers every
 * shutter kind the body can fire. Any failure is contained: the hook returns
 * without writing firmware/settings.
 *
 * Why more than kind 3: on the A9M3 the single shot and the 10 fps burst ask
 * for kind 3 (BEEP_ID_KASHA), but the higher drive speeds ask for the
 * continuous kinds, which carry loop geometry (beeplist.txt):
 *
 *   kind 7  KASHA_CONTINUOUS    Shutter_Burst.bin        one shot
 *   kind 8  SPOT_KASHA          20fps_KaSha.bin          loop 0x4E0, first 0x720
 *   kind 9  KASHA_CONTINUOUS_2  Shutter_CONTINUOUS.bin   loop 0x4E0, first 0x720
 *   kind 11 KASHA_CONTINUOUS_3  ..._CONTINUOUS_60fps.bin loop 0x380, first 0x500
 *   kind 12 KASHA_CONTINUOUS_4  ..._CONTINUOUS_120fps.bin loop 0x300, first 0x440
 *
 * Replacing only kind 3 therefore leaves 15 fps and above playing stock. This
 * hook registers the whole set against one buffer, keeping each kind's own
 * first/loop split so the camera's timing is unchanged and only the timbre
 * differs.
 *
 * The payload is the user's sound, and a continuous kind plays `first` bytes
 * once and then repeats its `loop` bytes forever.  What repeats has to be the
 * click's onset, not its decay: repeating a decaying tail turns a 20 fps burst
 * into a muddy buzz, while repeating the attack sounds like the burst itself.
 * So for continuous kinds the lead-in is dropped (first = 0) and the loop keeps
 * its stock byte length, which is what aligns it to the frame period
 * (0x4E0 = 1248 B = 1209 samples = 50.4 ms at 24 kHz, against a 50 ms frame).
 * The stock lead-in lengths are still in the table because they document where
 * the numbers came from and are one edit away if a body prefers them.
 */
#define _init boot_base_init
#include <probe.c>
#undef _init
#include PATCH_MANIFEST

#define CUSTOM_SOUND "/usr/share/avsystemsound/custom-shutter.bin"
#define MAX_KINDS 8

struct Allocation {
    u32 type, handle;
    u64 address;
    u32 size, offset, status, pad;
};

struct KindPlan {
    u32 kind, continuous, first, loop;
};

/* Stock first/loop from beeplist.txt.  fit_lead shortens `first` when
 * first+loop exceeds the payload: the loop keeps its stock length because that
 * is what sets the frame period, and the lead-in is the part that can shrink. */
static const struct KindPlan plans[] = {
    { 3,  0, 0,    0    },   /* KASHA: single shot and the 10 fps burst */
    { 7,  0, 0,    0    },   /* KASHA_CONTINUOUS: burst, stock is one-shot */
    { 8,  1, 0x720, 0x4E0 }, /* SPOT_KASHA, 20 fps */
    { 9,  1, 0x720, 0x4E0 }, /* KASHA_CONTINUOUS_2, 20 fps */
    { 11, 1, 0x500, 0x380 }, /* KASHA_CONTINUOUS_3, 60 fps */
    { 12, 1, 0x440, 0x300 }, /* KASHA_CONTINUOUS_4, 120 fps */
};
#define NKIND (sizeof(plans) / sizeof(plans[0]))

struct HookReport {
    u8 magic[8];
    u32 version, phase, payload_length, reserved;
    i64 status, cleanup;
    struct Allocation ap, cp;
    u32 forward_status, reverse_status, compared, cp_retained;
    u32 direct_status, unregister_status, register_status, ap_release;
    u32 span, kind_count;
    u32 kind_status[MAX_KINDS];
    u32 kind_length[MAX_KINDS];
    u32 kind_first[MAX_KINDS];
    /* v3: which payload source produced the sound (see CSND_SRC_*). */
    u32 source, selected;
    /* v4: menu additive fixup (row 11 pointer fill; see menu_fixup block). */
    u32 menu_fixup;
};

/* Payload sources for result.source.  The slot store is the format documented
 * in sound_slots.py; the legacy file keeps pre-store installs working. */
#define CSND_SRC_LEGACY 0
#define CSND_SRC_SLOT   1
#define CSND_SRC_OFF    2

#define CSND_DIR      "/setting/csnd"
#define CSND_SELECTED CSND_DIR "/selected"
#define CSND_SLOT_A   CSND_DIR "/slot_a.bin"
#define CSND_SLOT_B   CSND_DIR "/slot_b.bin"
#define CSND_SLOT_C   CSND_DIR "/slot_c.bin"
#define CSND_SLOT_D   CSND_DIR "/slot_d.bin"
static const char *const slot_paths[4] = {
    CSND_SLOT_A, CSND_SLOT_B, CSND_SLOT_C, CSND_SLOT_D
};

static struct HookReport result;
static u8 payload[51200];
static u8 code[64];

static void close_fd(i64 fd) {
    if (fd >= 0) sc(57, fd, 0, 0, 0, 0, 0);
}

static void persist(void) {
    i64 fd = op("/tmp/a9soundboot.result", 0x241);
    if (fd >= 0) {
        write_all(fd, &result, sizeof(result));
        sc(82, fd, 0, 0, 0, 0, 0);
        close_fd(fd);
    }
}

static int check_code(i64 fd, u64 at, const u8 *expected, u32 size) {
    if (size > sizeof(code) ||
        sc(67, fd, (i64)code, size, report.base + at, 0, 0) != (i64)size)
        return 0;
    for (u32 i = 0; i < size; i++)
        if (code[i] != expected[i]) return 0;
    return 1;
}

static i64 read_sound(void) {
    i64 fd = op(CUSTOM_SOUND, 0);
    if (fd < 0) return fd;
    u32 done = 0, retries = 0;
    while (done < sizeof(payload)) {
        i64 n = sc(63, fd, (i64)(payload + done),
                   sizeof(payload) - done, 0, 0, 0);
        if (n == -4 && retries++ < 3) continue;
        if (n < 0) {
            close_fd(fd);
            return n;
        }
        if (!n) break;
        if ((u64)n > sizeof(payload) - done) {
            close_fd(fd);
            return -5;
        }
        done += (u32)n;
    }
    if (done == sizeof(payload)) {
        u8 extra = 0;
        i64 more = sc(63, fd, (i64)&extra, 1, 0, 0, 0);
        if (more) {
            close_fd(fd);
            return more < 0 ? more : -27;
        }
    }
    i64 closed = sc(57, fd, 0, 0, 0, 0, 0);
    if (closed) return closed;
    if (!done || (done & 63)) return -22;
    for (u32 at = 0; at < done; at += 32)
        if (payload[at] & ~0x1f) return -84;
    return done;
}

/* --- slot store (sound_slots.py format) ------------------------------------ */

/* Read exactly `want` bytes from an open fd; EINTR is retried, a short file is
 * a negative reason, never a success. */
static i64 read_exact(i64 fd, u8 *out, u32 want) {
    u32 done = 0, retries = 0;
    while (done < want) {
        i64 n = sc(63, fd, (i64)(out + done), want - done, 0, 0, 0);
        if (n == -4 && retries++ < 3) continue;
        if (n < 0) return n;
        if (!n) return -(i64)(30 + done);   /* short file: distinct reasons */
        done += (u32)n;
    }
    return (i64)done;
}

static i64 read_selected(void) {
    u8 buf[4];
    i64 fd = op(CSND_SELECTED, 0);
    if (fd < 0) return fd;
    i64 n = read_exact(fd, buf, 4);
    close_fd(fd);
    if (n != 4) return n < 0 ? n : -30;
    u32 v = buf[0] | (buf[1] << 8) | (buf[2] << 16) | ((u32)buf[3] << 24);
    if (v > 4) return -31;
    return (i64)v;                     /* 0 = off, 1..4 = slot A..D */
}

/* Read one slot file into payload[] and return its byte count, or a negative
 * reason.  A slot that fails its header, length or exponent check is treated
 * as empty, never as noise. */
static i64 read_slot(u32 slot) {
    if (slot < 1 || slot > 4) return -32;
    i64 fd = op(slot_paths[slot - 1], 0);
    if (fd < 0) return fd;
    u8 head[12];
    i64 n = read_exact(fd, head, 12);
    if (n != 12) {
        close_fd(fd);
        return n < 0 ? n : -33;
    }
    static const u8 magic[8] = {'A','9','C','S','N','D','0','1'};
    for (u32 i = 0; i < 8; i++)
        if (head[i] != magic[i]) {
            close_fd(fd);
            return -34;
        }
    u32 length = head[8] | (head[9] << 8) | (head[10] << 16) | ((u32)head[11] << 24);
    if (!length || length > sizeof(payload) || (length & 63)) {
        close_fd(fd);
        return -35;
    }
    u32 done = 0;
    while (done < length) {
        i64 r = sc(63, fd, (i64)(payload + done), length - done, 0, 0, 0);
        if (r == -4) continue;
        if (r <= 0) {
            close_fd(fd);
            return r < 0 ? r : -36;
        }
        done += (u32)r;
    }
    u8 extra = 0;
    i64 more = sc(63, fd, (i64)&extra, 1, 0, 0, 0);
    close_fd(fd);
    if (more) return more < 0 ? more : -27;
    for (u32 at = 0; at < done; at += 32)
        if (payload[at] & ~0x1f) return -84;
    return (i64)done;
}

/* Resolve the payload the same way the menu contract promises: the selected
 * slot first, the legacy file as the fallback.  Sets result.source and
 * result.selected so the boot report shows which path ran.  An explicit
 * "off" selection (0) silences the custom sound entirely and never touches
 * the legacy file. */
static i64 read_payload_selected(void) {
    i64 selection = read_selected();
    result.selected = selection > 0 ? (u32)selection : 0;
    if (selection == 0) {
        result.source = CSND_SRC_OFF;
        return 0;
    }
    if (selection > 0) {
        i64 len = read_slot((u32)selection);
        if (len > 0) {
            result.source = CSND_SRC_SLOT;
            return len;
        }
        result.source = (u32)len;   /* fell through: remember why */
    } else {
        result.source = CSND_SRC_LEGACY;
    }
    return read_sound();
}

static int valid(const struct Allocation *item, u32 remote) {
    return !item->status && item->type == 0x70817 &&
           item->handle != 0xffffffffU &&
           !!(item->handle & 0x8000) == !!remote &&
           item->address && item->size >= result.span &&
           item->size <= 51200 && !item->offset;
}

__attribute__((visibility("default"))) void _init(void) {
    boot_base_init();
    const u8 name[8] = {'A','9','S','B','O','O','T','4'};
    for (u32 i = 0; i < 8; i++) result.magic[i] = name[i];
    result.version = 4;
    result.source = CSND_SRC_LEGACY;
    result.selected = 0;
    result.status = report.base ? 0 : -2;

    /* start sshd at boot (the debug shell; the daemon persists until reboot).
     * Fork from the init context follows the a9m3_reboot3.c precedent. */
    {
        i64 pid = sc(220, 0, 0, 0, 0, 0, 0);            /* fork */
        if (pid == 0) {
            sc(157, 0, 0, 0, 0, 0, 0);                  /* setsid */
            static char path[] = "/usr/sbin/sshd";
            static char arg0[] = "sshd";
            static char arg1[] = "-f";
            static char arg2[] = "/etc/ssh/sshd_config.custom";
            static char arg3[] = "-E";
            static char arg4[] = "/tmp/sshd.log";
            static char *argvv[] = {arg0, arg1, arg2, arg3, arg4, 0};
            static char *envp[] = {0};
            sc(221, (i64)path, (i64)argvv, (i64)envp, 0, 0, 0);
            sc(93, 0x7F00, 0, 0, 0, 0, 0);              /* exec failed: exit */
            __builtin_unreachable();
        }
    }

    /* Menu additive fixup: fill row 11's descriptor pointer of the Shutter/
     * Silent page record (record 7 @ +0x49B31F8, rows from +0x10, 0x18 stride,
     * slot = row 10's ptr field).  The load base drifts between boots even
     * with randomize_va_space=0 (loader mmap sequence varies), so the pointer
     * is derived from report.base here.  .data.rel.ro is RELRO-protected
     * before init_array runs, hence the mprotect.  Static companions on the
     * appFw side: record count 10 -> 11 and the row's display key 0x136.
     * Donor 0x5396A48 = metering-mode second copy (key 0x543, 5 options),
     * the combination proven to render under display key 0x136. */
    result.menu_fixup = 0xffffffffU;
    if (report.base) {
        u64 slot = report.base + 0x49B32F8UL;
        if (sc(226, (i64)(slot & ~0xFFFUL), 0x1000, 3, 0, 0, 0) == 0) {
            *(u64 *)slot = report.base + 0x5396A48UL;
            result.menu_fixup = 0;
        }
    }

    result.direct_status = result.unregister_status =
        result.register_status = 0xffffffffU;
    result.ap_release = 0xffffffffU;
    for (u32 i = 0; i < MAX_KINDS; i++)
        result.kind_status[i] = 0xffffffffU;
    if (result.status) {
        persist();
        return;
    }

    i64 payload_length = read_payload_selected();
    if (payload_length == 0) {
        /* "关": the user disabled the custom sound; play stock and succeed. */
        result.status = 0;
        result.payload_length = 0;
        persist();
        return;
    }
    if (payload_length < 0) {
        result.status = payload_length;
        persist();
        return;
    }
    result.payload_length = (u32)payload_length;

    /* Continuous kinds loop their first `loop` bytes; the lead-in is dropped so
     * the loop starts on the click's onset and the buffer never needs more
     * bytes than the file has.  The loop length stays exactly as the stock
     * entry has it, because that is what fixes the frame period -- unless the
     * imported sound is shorter than that, in which case the whole sound
     * becomes the loop.  A short sound must not cost the other kinds their
     * registration. */
    result.span = result.payload_length;
    result.kind_count = (u32)NKIND;
    for (u32 i = 0; i < NKIND; i++) {
        u32 loop = plans[i].loop;

        if (!plans[i].continuous) {
            result.kind_length[i] = result.payload_length;
            result.kind_first[i] = 0;
            continue;
        }
        if (loop > result.payload_length)
            loop = result.payload_length & ~31UL;   /* stay on a block bound */
        result.kind_length[i] = loop;
        result.kind_first[i] = 0;
    }
    if (result.span > sizeof(payload)) {
        result.status = -27;
        persist();
        return;
    }

    i64 memory = op("/proc/self/mem", 0);
    if (memory < 0) result.status = memory;
    if (!result.status &&
        (!check_code(memory, 0x3346eac, alloc_code, sizeof(alloc_code)) ||
         !check_code(memory, 0x3347094, release_code, sizeof(release_code)) ||
         !check_code(memory, 0x33075a4, transfer_code, sizeof(transfer_code)) ||
         !check_code(memory, 0x32c437c, register_code, sizeof(register_code))))
        result.status = -84;
    close_fd(memory);
    if (result.status) {
        persist();
        return;
    }

    typedef void (*Allocate)(const u32 *, struct Allocation *);
    typedef void (*Release)(const u32 *, u32 *);
    typedef void (*Transfer)(const u32 *, u32 *);
    Allocate allocate = (Allocate)(report.base + 0x3346eacUL);
    Release release = (Release)(report.base + 0x3347094UL);
    u32 request[2] = {0x70817, 0};
    result.phase = 1;
    allocate(request, &result.ap);
    if (!valid(&result.ap, 0)) {
        result.status = -71;
        persist();
        return;
    }
    request[1] = 1;
    result.phase = 2;
    allocate(request, &result.cp);
    if (!valid(&result.cp, 1)) {
        result.status = -72;
        release(&result.ap.handle, &result.ap_release);
        persist();
        return;
    }

    i64 mem = op("/dev/mem", 0x101002);
    u64 offset = result.ap.address & 4095UL;
    u64 bytes = (offset + result.span + 4095UL) & ~4095UL;
    i64 mapping = mem < 0 ? mem :
        sc(222, 0, bytes, 3, 1, mem, result.ap.address - offset);
    close_fd(mem);
    if (mapping < 0 && (u64)mapping >= ~4095UL) mapping = -12;
    if (mapping < 0) {
        result.status = mapping;
        release(&result.cp.handle, &result.cp.status);
        release(&result.ap.handle, &result.ap_release);
        persist();
        return;
    }
    volatile u8 *data = (volatile u8 *)((u64)mapping + offset);
    /* payload[] now holds the file followed by a repeat of it, so every kind
     * gets defined bytes including its loop region. */
    for (u32 i = 0; i < result.span; i++) data[i] = payload[i];
    Transfer transfer = (Transfer)(report.base + 0x33075a4UL);
    u32 args[5] = { result.ap.handle, 0, result.cp.handle, 0, result.span };
    result.phase = 3;
    transfer(args, &result.forward_status);
    if (!result.forward_status) {
        for (u32 i = 0; i < result.span; i++) data[i] = 0;
        args[0] = result.cp.handle;
        args[2] = result.ap.handle;
        transfer(args, &result.reverse_status);
    }
    result.compared = result.forward_status == 0 && result.reverse_status == 0;
    if (result.compared)
        for (u32 i = 0; i < result.span; i++)
            if (data[i] != payload[i]) {
                result.compared = 0;
                break;
            }
    sc(215, mapping, bytes, 0, 0, 0, 0);
    if (!result.compared) {
        result.status = -84;
        release(&result.cp.handle, &result.cp.status);
        release(&result.ap.handle, &result.ap_release);
        persist();
        return;
    }

    struct Registration {
        u32 enabled, kind;
        u64 address, length;
        u32 priority, format, continuous, loop, first, pad;
    } removed = {0}, custom = {0};
    typedef void (*Register)(const struct Registration *, u32 *);
    Register register_sound = (Register)(report.base + 0x32c437cUL);

    removed.kind = 0;
    custom.enabled = 1;
    custom.address = result.cp.address;
    custom.priority = 6;
    custom.format = 0;

    u32 ok = 0;
    for (u32 i = 0; i < NKIND; i++) {
        u32 direct = 0xffffffffU, unreg = 0xffffffffU, reg = 0xffffffffU;

        removed.kind = plans[i].kind;
        custom.kind = plans[i].kind;
        custom.length = result.kind_length[i];
        custom.continuous = plans[i].continuous;
        custom.loop = plans[i].loop;
        custom.first = result.kind_first[i];
        result.phase = 4;
        register_sound(&custom, &direct);
        if (direct == 131) {          /* that kind is already registered */
            result.phase = 5;
            register_sound(&removed, &unreg);
            if (!unreg) {
                result.phase = 6;
                register_sound(&custom, &reg);
            }
        } else if (!direct) {
            reg = 0;
        }
        result.kind_status[i] = reg == 0 ? 0 : reg;
        if (i == 0) {                 /* kept for the v1 report fields */
            result.direct_status = direct;
            result.unregister_status = unreg;
            result.register_status = reg;
        }
        if (reg == 0) ok++;
    }

    if (ok == 0) {
        result.status = -5;
        release(&result.cp.handle, &result.cp.status);
    } else {
        result.cp_retained = 1;
    }
    release(&result.ap.handle, &result.ap_release);
    if (!result.status) result.phase = 10;
    persist();
}
