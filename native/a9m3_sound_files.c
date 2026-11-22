/* Fixed-resource A9M3 shutter-sound transaction.
 *
 * Modes: 0 verify, 1 install candidate, 2 restore original.
 * Only the three paths in the generated manifest are touched. The host must
 * stage candidate and original bytes under /tmp/jiritsu before loading this
 * plugin as libJit.so. No firmware or settings are modified.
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

static i64 cl(i64 *fd) {
    if (*fd < 0) return 0;
    i64 result = sc(57, *fd, 0, 0, 0, 0, 0);
    *fd = -1;
    return result;
}

static i64 close_fd(i64 fd) {
    return fd < 0 ? 0 : sc(57, fd, 0, 0, 0, 0, 0);
}

static int same(const u8 *a, const u8 *b, u32 n) {
    for (u32 i = 0; i < n; i++) if (a[i] != b[i]) return 0;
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
    u32 version, mode, phase, count;
    i64 status, rollback, remount, readonly, plugin_unlink, euid, pid;
    u32 files_written, files_verified, reserved0, reserved1;
};

static struct Request req;
static struct Report result;
static u8 mounts[8192], asset[81920];
static int mounted_rw;

static i64 read_exact(i64 fd, u8 *out, u32 size, u64 offset) {
    u32 done = 0, retries = 0;
    while (done < size) {
        i64 got = sc(67, fd, (i64)(out + done), size - done, offset + done, 0, 0);
        if (got == -4 && retries++ < 3) continue;
        if (got <= 0 || (u64)got > size - done) return got < 0 ? got : -5;
        done += (u32)got;
    }
    return 0;
}

static int write_all(i64 fd, const u8 *data, u32 size) {
    u32 done = 0, retries = 0;
    while (done < size) {
        i64 wrote = sc(64, fd, (i64)(data + done), size - done, 0, 0, 0);
        if (wrote == -4 && retries++ < 3) continue;
        if (wrote <= 0 || (u64)wrote > size - done) return -5;
        done += (u32)wrote;
    }
    return 0;
}

static i64 hash_path(const char *path, u32 size, u8 out[32]) {
    i64 fd = op(path, 0, 0);
    if (fd < 0) return fd;
    SHA256 hash;
    sha_init(&hash);
    u32 done = 0;
    while (done < size) {
        u32 count = size - done;
        if (count > sizeof(asset)) count = sizeof(asset);
        i64 value = read_exact(fd, asset, count, done);
        if (value) {
            close_fd(fd);
            return value;
        }
        sha_add(&hash, asset, count);
        done += count;
    }
    u8 extra;
    i64 more = sc(67, fd, (i64)&extra, 1, size, 0, 0);
    i64 closed = close_fd(fd);
    if (more != 0) return more < 0 ? more : -17;
    if (closed) return closed;
    sha_end(&hash, out);
    return 0;
}

static i64 read_source(u32 index, int original) {
    const char *path = original ? origins[index] : candidates[index];
    u32 size = original ? original_sizes[index] : candidate_sizes[index];
    i64 fd = op(path, 0, 0);
    if (fd < 0) return fd;
    i64 value = read_exact(fd, asset, size, 0);
    u8 extra;
    i64 more = value ? 0 : sc(67, fd, (i64)&extra, 1, size, 0, 0);
    i64 closed = close_fd(fd);
    if (value) return value;
    if (more != 0) return more < 0 ? more : -17;
    if (closed) return closed;
    SHA256 hash;
    sha_init(&hash);
    sha_add(&hash, asset, size);
    u8 digest[32];
    sha_end(&hash, digest);
    return same(digest, original ? original_hashes[index] : candidate_hashes[index], 32) ? 0 : -84;
}

static i64 mount_state(const char *prefix, int ro) {
    i64 fd = op("/proc/mounts", 0, 0);
    if (fd < 0) return fd;
    i64 count = sc(63, fd, (i64)mounts, sizeof(mounts) - 1, 0, 0, 0);
    i64 closed = close_fd(fd);
    if (count <= 0 || count >= (i64)sizeof(mounts)) return closed ? closed : -75;
    u32 length = 0;
    while (prefix[length]) length++;
    u32 matches = 0;
    for (u32 i = 0; i + length + 3 <= (u32)count; i++) {
        if ((!i || mounts[i - 1] == '\n') && same(mounts + i, (const u8 *)prefix, length)) {
            if (mounts[i + length] != 'r' ||
                mounts[i + length + 1] != (ro ? 'o' : 'w') ||
                mounts[i + length + 2] != ',') return -30;
            matches++;
        }
    }
    return matches == 1 ? 0 : -22;
}

static i64 remount_usr(int ro) {
    i64 value = sc(40, 0, (i64)"/usr", 0, 0xc30UL + (ro ? 1 : 0), 0, 0);
    if (value) return value;
    return mount_state("/dev/nflasha15 /usr ext2 ", ro);
}

static i64 sync_dir(const char *path) {
    i64 fd = op(path, 0x10000, 0);
    if (fd == -22) return 0; /* camera vfat rejects directory handles */
    if (fd < 0) return fd;
    i64 value = sc(82, fd, 0, 0, 0, 0, 0);
    if (value == -22) value = 0; /* camera vfat rejects directory fsync */
    i64 closed = close_fd(fd);
    return value ? value : closed;
}

static i64 unlink_path(const char *path) {
    return sc(35, -100, (i64)path, 0, 0, 0, 0);
}

static i64 rename_path(const char *from, const char *to) {
    return sc(38, -100, (i64)from, -100, (i64)to, 0, 0);
}

static void make_temp(u32 index, char *out, u32 size) {
    const char *path = targets[index];
    u32 at = 0;
    while (path[at] && at + 1 < size) {
        out[at] = path[at];
        at++;
    }
    const char *suffix = ".a9sound.tmp";
    for (u32 i = 0; suffix[i] && at + 1 < size; i++) out[at++] = suffix[i];
    out[at] = 0;
}

static i64 write_source(u32 index, int original) {
    i64 value = read_source(index, original);
    if (value) return value;
    u32 size = original ? original_sizes[index] : candidate_sizes[index];
    char temporary[256];
    make_temp(index, temporary, sizeof(temporary));
    (void)unlink_path(temporary);
    i64 fd = op(temporary, 0x200c1, 0644);
    if (fd < 0) return fd;
    value = write_all(fd, asset, size);
    if (!value) value = sc(82, fd, 0, 0, 0, 0, 0);
    i64 closed = close_fd(fd);
    if (!value && closed) value = closed;
    if (!value) value = read_source(index, original);
    if (!value) value = rename_path(temporary, targets[index]);
    if (value) (void)unlink_path(temporary);
    return value;
}

static i64 verify_targets(int candidate) {
    u8 digest[32];
    for (u32 i = 0; i < file_count; i++) {
        u32 size = candidate ? candidate_sizes[i] : original_sizes[i];
        i64 value = hash_path(targets[i], size, digest);
        if (value) return value;
        if (!same(digest, candidate ? candidate_hashes[i] : original_hashes[i], 32)) return -116;
        result.files_verified++;
    }
    return 0;
}

static i64 rollback_all(int original) {
    i64 status = 0;
    for (u32 i = 0; i < file_count; i++) {
        i64 value = write_source(i, original);
        if (value && !status) status = value;
    }
    if (!status) status = sync_dir("/usr/share/avsystemsound");
    if (!status) status = sync_dir("/cp");
    return status;
}

static void work(void) {
    i64 fd = op("/tmp/jiritsu/a9sound.request", 0, 0);
    if (fd < 0) {
        result.status = fd;
        return;
    }
    i64 read = read_exact(fd, (u8 *)&req, sizeof(req), 0);
    i64 closed = close_fd(fd);
    if (read) {
        result.status = read;
        return;
    }
    if (closed) {
        result.status = closed;
        return;
    }
    if (!same(req.magic, (const u8 *)"A9SNDQ01", 8) || req.reserved || req.mode > 2) {
        result.status = -22;
        return;
    }
    result.mode = req.mode;
    result.phase = 1;
    result.status = mount_state("/dev/nflasha15 /usr ext2 ", 1);
    if (result.status) return;
    result.status = mount_state("/dev/nflasha8 /cp vfat ", 0);
    if (result.status) return;

    result.phase = 2;
    for (u32 i = 0; i < file_count; i++) {
        result.status = read_source(i, 1);
        if (result.status) return;
        result.status = read_source(i, 0);
        if (result.status) return;
    }
    result.status = verify_targets(req.mode == 2);
    if (result.status) return;
    if (!req.mode) {
        result.phase = 9;
        return;
    }

    result.phase = 3;
    result.remount = remount_usr(0);
    if (result.remount) {
        result.status = result.remount;
        return;
    }
    mounted_rw = 1;
    result.phase = 4;
    for (u32 i = 0; i < file_count; i++) {
        result.status = write_source(i, req.mode != 1);
        if (result.status) return;
        result.files_written++;
    }
    result.phase = 5;
    result.files_verified = 0;
    result.status = verify_targets(req.mode == 1);
    if (result.status) return;
    result.status = sync_dir("/usr/share/avsystemsound");
    if (!result.status) result.status = sync_dir("/cp");
    if (result.status) return;
    result.phase = 9;
}

__attribute__((visibility("default"))) void _init(void) {
    for (u32 i = 0; i < 8; i++) result.magic[i] = ((const u8 *)"A9SND001")[i];
    result.version = 1;
    result.count = file_count;
    result.euid = sc(175, 0, 0, 0, 0, 0, 0);
    result.pid = sc(172, 0, 0, 0, 0, 0, 0);
    result.plugin_unlink = unlink_path("/tmp/jiritsu/libJit.so");
    if (result.plugin_unlink) result.status = result.plugin_unlink;
    else work();

    if (result.status && (result.mode == 1 || result.mode == 2) && mounted_rw) {
        result.rollback = rollback_all(result.mode == 1);
    }
    if (mounted_rw) {
        result.readonly = remount_usr(1);
        if (!result.status && result.readonly) result.status = result.readonly;
    } else {
        result.readonly = mount_state("/dev/nflasha15 /usr ext2 ", 1);
    }
    i64 out = op("/tmp/jiritsu/a9sound.result", 0x241, 0644);
    if (out >= 0) {
        write_all(out, (const u8 *)&result, sizeof(result));
        sc(82, out, 0, 0, 0, 0, 0);
        close_fd(out);
    }
}
