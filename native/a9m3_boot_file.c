/* Exact-file install/remove worker for one reviewed /usr boot asset.
 *
 * Modes: 0 verify, 1 create absent target, 2 remove exact owned target.
 * Unknown contents, an existing target, or a stale temporary file stop work.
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

static i64 op(const char *path, i64 flags, u32 mode) {
    return sc(56, -100, (i64)path, flags, mode, 0, 0);
}

static i64 close_fd(i64 fd) {
    return fd < 0 ? 0 : sc(57, fd, 0, 0, 0, 0, 0);
}

static int same(const u8 *a, const u8 *b, u32 size) {
    for (u32 i = 0; i < size; i++) if (a[i] != b[i]) return 0;
    return 1;
}

#include "sha256.h"
#include PATCH_MANIFEST

struct Request {
    u8 magic[8];
    u32 mode, reserved;
};

struct Report {
    u8 magic[8];
    u32 version, mode, phase, present_before, present_after, reserved;
    i64 status, rollback, remount, readonly, plugin_unlink, euid, pid;
    u32 bytes_written, files_verified, reserved2, reserved3;
};

static struct Request request;
static struct Report result;
static u8 mounts[8192], payload[65536];
static int mounted_rw, created;

_Static_assert(sizeof(struct Report) == 104, "Boot-file report ABI");

static i64 read_exact(i64 fd, u8 *out, u32 size, u64 offset) {
    u32 done = 0, retries = 0;
    while (done < size) {
        i64 got = sc(67, fd, (i64)(out + done), size - done,
                     offset + done, 0, 0);
        if (got == -4 && retries++ < 3) continue;
        if (got <= 0 || (u64)got > size - done) return got < 0 ? got : -5;
        done += (u32)got;
    }
    return 0;
}

static i64 write_all(i64 fd, const u8 *data, u32 size) {
    u32 done = 0, retries = 0;
    while (done < size) {
        i64 wrote = sc(64, fd, (i64)(data + done), size - done, 0, 0, 0);
        if (wrote == -4 && retries++ < 3) continue;
        if (wrote <= 0 || (u64)wrote > size - done) return -5;
        done += (u32)wrote;
    }
    return 0;
}

static i64 hash_path(const char *path, u32 size, u8 digest[32]) {
    i64 fd = op(path, 0, 0);
    if (fd < 0) return fd;
    SHA256 hash;
    sha_init(&hash);
    i64 value = read_exact(fd, payload, size, 0);
    u8 extra;
    i64 more = value ? 0 : sc(67, fd, (i64)&extra, 1, size, 0, 0);
    i64 closed = close_fd(fd);
    if (value) return value;
    if (more != 0) return more < 0 ? more : -17;
    if (closed) return closed;
    sha_add(&hash, payload, size);
    sha_end(&hash, digest);
    return 0;
}

static i64 staged(void) {
    i64 fd = op("/tmp/jiritsu/a9boot.payload", 0, 0);
    if (fd < 0) return fd;
    i64 value = read_exact(fd, payload, target_bytes, 0);
    u8 extra;
    i64 more = value ? 0 : sc(67, fd, (i64)&extra, 1, target_bytes, 0, 0);
    i64 closed = close_fd(fd);
    if (value) return value;
    if (more != 0) return more < 0 ? more : -17;
    if (closed) return closed;
    SHA256 hash;
    u8 digest[32];
    sha_init(&hash);
    sha_add(&hash, payload, target_bytes);
    sha_end(&hash, digest);
    return same(digest, target_sha256, 32) ? 0 : -84;
}

static i64 mount_state(int readonly) {
    i64 fd = op("/proc/mounts", 0, 0);
    if (fd < 0) return fd;
    i64 count = sc(63, fd, (i64)mounts, sizeof(mounts) - 1, 0, 0, 0);
    i64 closed = close_fd(fd);
    if (count <= 0 || count >= (i64)sizeof(mounts)) return closed ? closed : -75;
    const char *prefix = "/dev/nflasha15 /usr ext2 ";
    u32 length = 0;
    while (prefix[length]) length++;
    u32 matches = 0;
    for (u32 i = 0; i + length + 3 <= (u32)count; i++) {
        if ((!i || mounts[i - 1] == '\n') &&
            same(mounts + i, (const u8 *)prefix, length)) {
            if (mounts[i + length] != 'r' ||
                mounts[i + length + 1] != (readonly ? 'o' : 'w') ||
                mounts[i + length + 2] != ',') return -30;
            matches++;
        }
    }
    return matches == 1 ? 0 : -22;
}

static i64 remount_usr(int readonly) {
    i64 value = sc(40, 0, (i64)"/usr", 0,
                   0xc30UL + (readonly ? 1 : 0), 0, 0);
    return value ? value : mount_state(readonly);
}

static i64 sync_target_dir(void) {
    i64 fd = op(target_dir, 0x10000, 0);
    if (fd < 0) return fd;
    i64 value = sc(82, fd, 0, 0, 0, 0, 0);
    i64 closed = close_fd(fd);
    return value ? value : closed;
}

static i64 target_state(void) {
    i64 fd = op(target, 0, 0);
    if (fd == -2) return 0;
    i64 closed = close_fd(fd);
    return closed ? closed : 1;
}

static i64 verify_target(void) {
    u8 digest[32];
    i64 value = hash_path(target, target_bytes, digest);
    if (value) return value;
    return same(digest, target_sha256, 32) ? 0 : -116;
}

static i64 rollback_create(void) {
    i64 value = sc(35, -100, (i64)temporary, 0, 0, 0, 0);
    if (value == -2) value = 0;
    i64 target_value = sc(35, -100, (i64)target, 0, 0, 0, 0);
    if (target_value == -2) target_value = 0;
    return value ? value : target_value;
}

static void work(void) {
    result.phase = 1;
    result.status = mount_state(1);
    if (result.status) return;
    i64 state = target_state();
    if (state > 1 || state < 0) {
        result.status = state > 1 ? -5 : state;
        return;
    }
    result.present_before = (u32)state;
    if (result.status) return;
    result.phase = 2;
    result.status = staged();
    if (result.status) return;

    if (request.mode == 0) {
        if (result.present_before) {
            result.status = verify_target();
            if (!result.status) result.files_verified = 1;
        }
        result.present_after = result.present_before;
        result.phase = 9;
        return;
    }
    if (request.mode == 1) {
        if (result.present_before) {
            result.status = -17;
            return;
        }
        i64 stale = op(temporary, 0, 0);
        if (stale != -2) {
            close_fd(stale);
            result.status = stale < 0 ? stale : -17;
            return;
        }
    } else {
        if (!result.present_before) {
            result.status = -2;
            return;
        }
        result.status = verify_target();
        if (result.status) return;
    }

    result.phase = 3;
    result.remount = remount_usr(0);
    if (result.remount) {
        result.status = result.remount;
        return;
    }
    mounted_rw = 1;

    if (request.mode == 1) {
        result.phase = 4;
        i64 fd = op(temporary, 0x200c1, 0644);
        if (fd < 0) {
            result.status = fd;
            return;
        }
        created = 1;
        i64 value = write_all(fd, payload, target_bytes);
        if (!value) value = sc(82, fd, 0, 0, 0, 0, 0);
        i64 closed = close_fd(fd);
        if (!value) value = closed;
        if (!value) {
            u8 digest[32];
            value = hash_path(temporary, target_bytes, digest);
            if (!value && !same(digest, target_sha256, 32)) value = -84;
        }
        if (!value) value = sc(38, -100, (i64)temporary, -100, (i64)target, 0, 0);
        if (value) {
            result.status = value;
            return;
        }
        result.bytes_written = target_bytes;
        result.phase = 5;
        result.status = verify_target();
        if (!result.status) result.files_verified = 1;
    } else {
        result.phase = 6;
        result.status = sc(35, -100, (i64)target, 0, 0, 0, 0);
        if (!result.status) result.files_verified = 1;
    }
    if (!result.status) result.status = sync_target_dir();
    state = target_state();
    if (state < 0 && !result.status) result.status = state;
    if (state > 1 && !result.status) result.status = -5;
    if (state >= 0 && state <= 1) result.present_after = (u32)state;
    if (!result.status && request.mode == 1 && result.present_after != 1)
        result.status = -5;
    if (!result.status && request.mode == 2 && result.present_after != 0)
        result.status = -5;
    if (!result.status) result.phase = 9;
}

__attribute__((visibility("default"))) void _init(void) {
    for (u32 i = 0; i < 8; i++) result.magic[i] = ((const u8 *)"A9BOOT1")[i];
    result.version = 1;
    result.euid = sc(175, 0, 0, 0, 0, 0, 0);
    result.pid = sc(172, 0, 0, 0, 0, 0, 0);
    result.plugin_unlink = sc(35, -100, (i64)"/tmp/jiritsu/libJit.so", 0, 0, 0, 0);
    if (result.plugin_unlink && result.plugin_unlink != -2) {
        result.status = result.plugin_unlink;
    } else {
        result.plugin_unlink = 0;
        i64 fd = op("/tmp/jiritsu/a9boot.request", 0, 0);
        if (fd < 0) {
            result.status = fd;
        } else {
            i64 value = read_exact(fd, (u8 *)&request, sizeof(request), 0);
            i64 closed = close_fd(fd);
            if (!value) value = closed;
            if (value) {
                result.status = value;
            } else if (!same(request.magic, (const u8 *)"A9BOOTQ1", 8) ||
                       request.reserved || request.mode > 2) {
                result.status = -22;
            } else {
                result.mode = request.mode;
                work();
            }
        }
    }

    if (result.status && created) result.rollback = rollback_create();
    if (mounted_rw) {
        result.readonly = remount_usr(1);
        if (!result.status && result.readonly) result.status = result.readonly;
    } else {
        result.readonly = mount_state(1);
    }
    i64 out = op("/tmp/jiritsu/a9boot.result", 0x241, 0644);
    if (out >= 0) {
        write_all(out, (const u8 *)&result, sizeof(result));
        sc(82, out, 0, 0, 0, 0, 0);
        close_fd(out);
    }
}
