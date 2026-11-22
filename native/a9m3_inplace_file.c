/* Inode-preserving fixed-window patch for one reviewed /usr file. */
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

static i64 op(const char *path, i64 flags) {
    return sc(56, -100, (i64)path, flags, 0644, 0, 0);
}

static i64 close_fd(i64 fd) {
    return fd < 0 ? 0 : sc(57, fd, 0, 0, 0, 0, 0);
}

static int same(const u8 *a, const u8 *b, u32 size) {
    for (u32 i = 0; i < size; i++) if (a[i] != b[i]) return 0;
    return 1;
}

#include "sha256.h"

struct Stat {
    u64 dev, ino;
    u32 mode, nlink, uid, gid;
    u64 rdev, pad1;
    i64 size;
    u32 blksize, pad2;
    u64 blocks, rest[7];
};

struct Window {
    u64 offset;
    u32 length;
    const u8 *before, *after;
};

#include PATCH_MANIFEST

struct Request {
    u8 magic[8];
    u32 mode, reserved;
};

struct Report {
    u8 magic[8];
    u32 version, mode, phase, reserved;
    i64 status, rollback, remount, readonly, euid, pid;
    u64 inode;
    u32 windows, bytes, reserved2, reserved3;
};

static struct Request request;
static struct Report result;
static u8 mounts[8192], buffer[4096];
static int mounted_rw, patched;

_Static_assert(sizeof(struct Stat) == 128, "stat ABI");
_Static_assert(sizeof(struct Report) == 96, "in-place report ABI");

static i64 read_exact(i64 fd, u8 *out, u32 size, u64 offset, int positional) {
    u32 done = 0, retries = 0;
    while (done < size) {
        i64 got = positional
            ? sc(67, fd, (i64)(out + done), size - done, offset + done, 0, 0)
            : sc(63, fd, (i64)(out + done), size - done, 0, 0, 0);
        if (got == -4 && retries++ < 3) continue;
        if (got <= 0 || (u64)got > size - done) return got < 0 ? got : -5;
        done += (u32)got;
    }
    return 0;
}

static i64 write_exact(i64 fd, const u8 *data, u32 size, u64 offset) {
    u32 done = 0, retries = 0;
    while (done < size) {
        i64 wrote = sc(68, fd, (i64)(data + done), size - done,
                       offset + done, 0, 0);
        if (wrote == -4 && retries++ < 3) continue;
        if (wrote <= 0 || (u64)wrote > size - done) return -5;
        done += (u32)wrote;
    }
    return 0;
}

static i64 hash_fd(i64 fd, u8 out[32]) {
    SHA256 hash;
    sha_init(&hash);
    u64 at = 0;
    while (at < file_size) {
        u32 count = sizeof(buffer);
        if ((u64)count > file_size - at) count = (u32)(file_size - at);
        i64 value = read_exact(fd, buffer, count, at, 1);
        if (value) return value;
        sha_add(&hash, buffer, count);
        at += count;
    }
    u8 extra;
    i64 more = sc(67, fd, (i64)&extra, 1, file_size, 0, 0);
    if (more != 0) return more < 0 ? more : -17;
    sha_end(&hash, out);
    return 0;
}

static i64 verify_hash(i64 fd, const u8 expected[32]) {
    u8 digest[32];
    i64 value = hash_fd(fd, digest);
    if (value) return value;
    return same(digest, expected, 32) ? 0 : -116;
}

static i64 verify_windows(i64 fd, int after) {
    for (u32 i = 0; i < window_count; i++) {
        const struct Window *w = &windows[i];
        if (w->length > sizeof(buffer)) return -22;
        i64 value = read_exact(fd, buffer, w->length, w->offset, 1);
        if (value) return value;
        if (!same(buffer, after ? w->after : w->before, w->length)) return -84;
    }
    return 0;
}

static i64 patch(i64 fd, int after, int reverse) {
    for (u32 j = 0; j < window_count; j++) {
        u32 i = reverse ? window_count - 1 - j : j;
        const struct Window *w = &windows[i];
        i64 value = write_exact(fd, after ? w->after : w->before,
                                w->length, w->offset);
        if (value) return value;
    }
    return sc(82, fd, 0, 0, 0, 0, 0);
}

static i64 mount_state(int readonly) {
    i64 fd = op("/proc/mounts", 0);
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

static i64 remount(int readonly) {
    i64 value = sc(40, 0, (i64)"/usr", 0,
                   0xc30UL + (readonly ? 1 : 0), 0, 0);
    return value ? value : mount_state(readonly);
}

static void work(void) {
    result.phase = 1;
    result.status = mount_state(1);
    if (result.status) return;
    i64 fd = op(target, 0);
    if (fd < 0) {
        result.status = fd;
        return;
    }
    struct Stat initial;
    result.status = sc(80, fd, (i64)&initial, 0, 0, 0, 0);
    if (!result.status && initial.size != (i64)file_size) result.status = -22;
    if (!result.status) result.status = verify_hash(fd, before_sha256);
    close_fd(fd);
    if (result.status) return;

    result.phase = 2;
    result.remount = remount(0);
    if (result.remount) {
        result.status = result.remount;
        return;
    }
    mounted_rw = 1;
    fd = op(target, 2);
    if (fd < 0) {
        result.status = fd;
        return;
    }
    struct Stat current;
    result.status = sc(80, fd, (i64)&current, 0, 0, 0, 0);
    if (!result.status &&
        (current.dev != initial.dev || current.ino != initial.ino ||
         current.size != initial.size)) result.status = -116;
    result.inode = current.ino;
    if (!result.status) result.status = verify_hash(fd, before_sha256);
    if (!result.status) result.status = verify_windows(fd, 0);
    if (result.status) {
        close_fd(fd);
        return;
    }

    result.phase = 3;
    result.status = patch(fd, 1, 0);
    if (!result.status) {
        patched = 1;
        result.bytes = 0;
        for (u32 i = 0; i < window_count; i++) result.bytes += windows[i].length;
        result.phase = 4;
        result.status = verify_windows(fd, 1);
    }
    if (!result.status) {
        result.phase = 5;
        result.status = verify_hash(fd, after_sha256);
    }
    if (result.status && patched) {
        result.phase = 6;
        result.rollback = patch(fd, 0, 1);
        if (!result.rollback) result.rollback = verify_hash(fd, before_sha256);
    }
    close_fd(fd);
    if (!result.status) result.phase = 9;
}

__attribute__((visibility("default"))) void _init(void) {
    for (u32 i = 0; i < 8; i++) result.magic[i] = ((const u8 *)"A9IPAT1")[i];
    result.version = 1;
    result.windows = window_count;
    result.euid = sc(175, 0, 0, 0, 0, 0, 0);
    result.pid = sc(172, 0, 0, 0, 0, 0, 0);
    i64 plugin = sc(35, -100, (i64)"/tmp/jiritsu/libJit.so", 0, 0, 0, 0);
    if (plugin && plugin != -2) result.status = plugin;
    else {
        i64 input = op("/tmp/jiritsu/a9ipatch.request", 0);
        if (input < 0) result.status = input;
        else {
            i64 value = read_exact(input, (u8 *)&request, sizeof(request), 0, 0);
            i64 closed = close_fd(input);
            if (!value) value = closed;
            if (value) result.status = value;
            else if (!same(request.magic, (const u8 *)"A9IPAT1", 8) ||
                     request.reserved || request.mode > 1) result.status = -22;
            else {
                result.mode = request.mode;
                work();
            }
        }
    }
    if (mounted_rw) {
        result.remount = remount(1);
        if (result.remount == -16) {
            result.readonly = -16;
        } else {
            result.readonly = result.remount;
            if (!result.status && result.remount) result.status = result.remount;
        }
    } else result.readonly = mount_state(1);
    i64 output = op("/tmp/jiritsu/a9ipatch.result", 0x241);
    if (output >= 0) {
        write_exact(output, (const u8 *)&result, sizeof(result), 0);
        sc(82, output, 0, 0, 0, 0, 0);
        close_fd(output);
    }
}
