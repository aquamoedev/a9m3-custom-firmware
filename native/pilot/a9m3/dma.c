#define _GNU_SOURCE
#include "internal.h"
#include "cp_ranges.h"
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

struct transfer {
    uint8_t pcie, channel, direction, pad;
    uint32_t size;
    uint64_t src, dst;
};
_Static_assert(sizeof(struct transfer) == 24 && offsetof(struct transfer, dst) == 16 &&
               _IOW('P', 1, struct transfer) == 0x40185001u, "pcidma ABI");
enum { PAGE = 4096, LINE = 64, GUARD = 0xa5 };

static uint64_t physical(int fd, const unsigned char *p, size_t bytes)
{
    uint64_t first = 0;
    for (size_t i = 0; i < bytes; i += PAGE) {
        off_t pos = ((uintptr_t)(p+i) / PAGE) * sizeof(uint64_t);
        uint64_t e;
        if (pread(fd, &e, sizeof e, pos) != sizeof e || (e >> 62) != 2) return 0;
        uint64_t pfn = e & ((1ULL << 55) - 1);
        if (pfn < 0x400000 || pfn >= 0x500000) return 0;
        uint64_t pa = pfn << 12;
        if (!i) first = pa;
        if (pa != first + i) return 0;
    }
    return first;
}

static void sync_pages(unsigned char *p, size_t bytes)
{
    __asm__ volatile("dsb sy" ::: "memory");
    for (size_t i = 0; i < bytes; i += LINE)
        __asm__ volatile("dc civac, %0" :: "r"(p+i) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
}

/* A status snapshot does not reserve a hardware channel. Poll status only. */
static int ready(unsigned *count)
{
    for (unsigned attempt = 0; attempt < 250; ++attempt) {
        FILE *f = fopen("/proc/driver/pcie/0/dma", "r");
        if (!f) return 0;
        char line[256];
        int ok = 0;
        while (fgets(line, sizeof line, f)) {
            if (strncmp(line, "7 ", 2)) continue;
            unsigned err, started, done;
            char extra;
            ok = sscanf(line, "7 idle rdy pending=0 NL cnt=%u,%u,%u %c",
                        &err, &started, &done, &extra) == 3 && !err && started == done;
            if (ok) *count = done;
            break;
        }
        fclose(f);
        if (ok) return 1;
        usleep(4000);
    }
    return 0;
}

/* Caller holds CP lock and checked the complete span. Small transfers have
 * guards on both sides within one page. Large transfers require a contiguous
 * pair. mlock + PFN checks are not equivalent to a kernel DMA mapping. */
static PilotStatus transfer_once(uint64_t bus, void *buf, size_t n, int is_write)
{
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    if (sysconf(_SC_PAGESIZE) != PAGE || ((ctr >> 16) & 15) != 4)
        return PILOT_STATUS_UNSUPPORTED;
    if (!n || n > PAGE || !buf) return PILOT_STATUS_RANGE;
    size_t bytes = n <= PAGE - LINE*2 ? PAGE : 2*PAGE;
    size_t offset = ((bytes - n) / 2) & ~(size_t)(LINE - 1);
    unsigned char *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return PILOT_STATUS_SYSTEM;
    PilotStatus result = PILOT_STATUS_SYSTEM;
    int pm = -1, fd = -1;
    struct stat st;
    unsigned before, after;
    if (mlock(p, bytes)) goto finish;
    memset(p, GUARD, bytes);
    if (is_write) memcpy(p + offset, buf, n);
    pm = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    if (pm < 0) goto finish;
    uint64_t pa = physical(pm, p, bytes);
    if (!pa) goto finish;
    fd = open("/dev/pcidma", (is_write ? O_RDWR : O_RDONLY) | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 || fstat(fd, &st) || !S_ISCHR(st.st_mode) || st.st_rdev != makedev(240,1))
        goto finish;
    struct transfer xfer = {
        .pcie = 0, .channel = 7, .direction = (uint8_t)(is_write ? 1u : 0u), .pad = 0,
        .size = (uint32_t)n,
        .src = is_write ? (pa + offset) : bus,
        .dst = is_write ? bus : (pa + offset),
    };
    sync_pages(p, bytes);
    if (!ready(&before) || physical(pm, p, bytes) != pa) goto finish;
    result = PILOT_STATUS_IO;
    int rc = ioctl(fd, _IOW('P', 1, struct transfer), &xfer); /* once, even on EINTR */
    int balanced = ready(&after) && after == before + 1u;
    if (!is_write) sync_pages(p, bytes);
    if (rc || !balanced || physical(pm, p, bytes) != pa) goto finish;
    for (size_t i = 0; i < bytes; ++i)
        if ((i < offset || i >= offset + n) && p[i] != GUARD) goto finish;
    if (!is_write) memcpy(buf, p + offset, n);
    result = PILOT_STATUS_OK;
finish:
    if (fd >= 0) close(fd);
    if (pm >= 0) close(pm);
    /* On uncertain completion quarantine the locked mapping until exit. */
    if (result != PILOT_STATUS_IO) munmap(p, bytes);
    return result;
}

PilotStatus a9m3_dma_read(uint64_t bus, void *out, size_t n)
{
    if (!a9m3_cp_allowed(bus, n)) return PILOT_STATUS_RANGE;
    return transfer_once(bus, out, n, 0);
}

PilotStatus a9m3_dma_write(uint64_t bus, const void *in, size_t n)
{
    if (!in || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    if (a9m3_write_class(bus, n) != A9_DATA) return PILOT_STATUS_RANGE;
    return transfer_once(bus, (void *)in, n, 1);
}

PilotStatus a9m3_dma_read_status(void *out, size_t n)
{
    if (!out || n != PILOT_A9M3_CP_STATUS_BYTES) return PILOT_STATUS_INVALID_ARGUMENT;
    return transfer_once(PILOT_A9M3_CP_STATUS_VA, out, n, 0);
}

#ifdef PILOT_A9M3_TEST
/* Test executable only, isolated single-shot comparison. The last 32 file
 * bytes now overlap BSS. Never expose live BSS bytes through PilotApi. */
PilotStatus a9m3_test_tail(void)
{
    unsigned char tail[32];
    const unsigned char zeros[32] = {0};
    PilotStatus rc = transfer_once(0x014efc58, tail, sizeof tail, 0);
    if (rc) return rc;
    return memcmp(tail, zeros, sizeof tail) ? PILOT_STATUS_CONFLICT : PILOT_STATUS_OK;
}
#endif
