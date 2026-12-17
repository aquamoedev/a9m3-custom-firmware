/* One diagnostic read of the 4.00 CP boot layout. No arbitrary address,
 * channel or direction. This is not a general DMA buffer allocator. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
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
_Static_assert(sizeof(struct transfer) == 24 &&
               _IOW('P', 1, struct transfer) == 0x40185001u, "pcidma ABI");

/* Stock cpapp-b.bin + 0x20000, unique within the verified image. */
static const unsigned char expected[32] = {
    0x54,0x09,0x67,0x00,0x00,0xd0,0xc4,0x01,0x00,0x20,0x00,0x00,0x00,0xf0,0xc4,0x01,
    0x00,0x00,0xc5,0x01,0x00,0x20,0x00,0x00,0x00,0x20,0xc5,0x01,0x00,0x30,0xc5,0x01
};

static uint64_t page_address(int fd, const unsigned char *p)
{
    uint64_t e;
    off_t pos = ((uintptr_t)p / 4096) * sizeof e;
    if (pread(fd, &e, sizeof e, pos) != sizeof e || (e >> 62) != 2) return 0;
    uint64_t pfn = e & ((1ULL << 55) - 1);
    /* AP System RAM observed on this body. */
    return pfn >= 0x400000 && pfn < 0x500000 ? pfn << 12 : 0;
}

static int ready(void)
{
    FILE *f = fopen("/proc/driver/pcie/0/dma", "r");
    if (!f) return 0;
    char line[256];
    int ok = 0;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "7 ", 2)) continue;
        unsigned error, started, done;
        ok = sscanf(line, "7 idle rdy pending=0 NL cnt=%u,%u,%u",
                    &error, &started, &done) == 3 && !error && started == done;
        break;
    }
    fclose(f);
    return ok;
}

static void sync_line(unsigned char *p)
{
    __asm__ volatile("dsb sy\n dc civac, %0\n dsb sy" :: "r"(p) : "memory");
}

/* All resources belong to this short-lived process. Keep the page locked
 * through close and verification. Never retry a transfer, even on EINTR. */
int main(int argc, char **argv)
{
    int sample = argc == 2 && !strcmp(argv[1], "--sample");
    if (argc != 1 && !sample) return 2;
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    if (sysconf(_SC_PAGESIZE) != 4096 || ((ctr >> 16) & 15) != 4) {
        fputs("unexpected page/cache line size\n", stderr);
        return 3;
    }
    unsigned char *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                               MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED || mlock(page, 4096)) { perror("locked page"); return 4; }
    memset(page, 0xa5, 4096);
    int pm = open("/proc/self/pagemap", O_RDONLY);
    uint64_t pa = page_address(pm, page);
    if (!pa) { fputs("AP page outside known RAM or unavailable\n", stderr); return 5; }
    unsigned char *buf = page + 2048;
    sync_line(buf);
    int fd = open("/dev/pcidma", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    if (fd < 0 || fstat(fd, &st)) { perror("pcidma"); return 6; }
    if (!S_ISCHR(st.st_mode) || st.st_rdev != makedev(240, 1)) return 7;
    if (!sample) {
        printf("locked AP RAM, 64-byte cache line, O_RDONLY, ready=%d\n", ready());
        return 0;
    }
    /* Readiness is transient. Poll only status, at most ~1 second. */
    unsigned n = 0;
    while (!ready()) {
        if (++n == 250) { fputs("no idle ready channel\n", stderr); return 8; }
        usleep(4000);
    }
    if (page_address(pm, page) != pa) return 8;
    struct transfer rd = {0, 7, 0, 0, sizeof expected, 0x128000, pa + 2048};
    int rc = ioctl(fd, _IOW('P', 1, struct transfer), &rd);
    int err = errno;
    sync_line(buf);
    close(fd);
    printf("ioctl rc=%d errno=%d\n", rc, rc < 0 ? err : 0);
    if (rc || page_address(pm, page) != pa) return 9;
    for (size_t i = 0; i < 4096; ++i) {
        if ((i < 2048 || i >= 2048 + sizeof expected) && page[i] != 0xa5) return 10;
    }
    if (memcmp(buf, expected, sizeof expected)) {
        fputs("CP signature mismatch\n", stderr);
        return 11;
    }
    puts("CP 0x128000: 32 bytes match stock +0x20000, page guards intact");
    return 0;
}
