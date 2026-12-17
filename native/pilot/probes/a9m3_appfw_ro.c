/* Standalone Linux diagnostic, deliberately outside the PilotApi fixture.
 * Accept only im.elf's original 4.00 RX extent, never an address argument. */
#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define APPFW "/usr/lib/appFw.so"
#define RX_BYTES 0x4978d7dUL
#define ENTRY 0x17be2d0UL

static void require(int ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "appfw: %s failed\n", what);
        exit(1);
    }
}

static unsigned long rx_base(int proc, const struct stat *st)
{
    FILE *maps = fdopen(openat(proc, "maps", O_RDONLY), "r");
    require(maps != NULL, "open maps");
    unsigned long base = 0, start, end, offset, ino;
    unsigned maj, min;
    char line[512], perm[5], path[256];
    while (fgets(line, sizeof line, maps)) {
        if (sscanf(line, "%lx-%lx %4s %lx %x:%x %lu %255s", &start, &end,
                   perm, &offset, &maj, &min, &ino, path) != 8 ||
            strcmp(path, APPFW) || offset || strcmp(perm, "r-xp")) continue;
        require(!base && start && end > start && end - start >= RX_BYTES &&
                st->st_ino == ino && st->st_dev == makedev(maj, min), "RX identity");
        base = start;
    }
    require(!ferror(maps) && base, "unique RX mapping");
    fclose(maps);
    return base;
}

int main(int argc, char **argv)
{
    require(argc == 2 && *argv[1] && strlen(argv[1]) <= 10 &&
            !argv[1][strspn(argv[1], "0123456789")], "usage: a9m3_appfw_ro PID");
    char name[32] = {0};
    snprintf(name, sizeof name, "/proc/%s", argv[1]);
    int proc = open(name, O_RDONLY | O_DIRECTORY);
    require(proc >= 0, "open process");
    int comm = openat(proc, "comm", O_RDONLY);
    require(comm >= 0 && read(comm, name, sizeof name) == 7 &&
            !memcmp(name, "im.elf\n", 7), "process identity");
    close(comm);
    int file = open(APPFW, O_RDONLY | O_NOFOLLOW);
    struct stat st;
    require(file >= 0 && !fstat(file, &st) && S_ISREG(st.st_mode) &&
            st.st_size >= (off_t)RX_BYTES, "open appFw");
    unsigned long base = rx_base(proc, &st);
    int mem = openat(proc, "mem", O_RDONLY);
    require(mem >= 0, "open process memory read-only");
    Elf64_Ehdr hdr, disk;
    require(pread(mem, &hdr, sizeof hdr, base) == sizeof hdr &&
            pread(file, &disk, sizeof disk, 0) == sizeof disk &&
            !memcmp(&hdr, &disk, sizeof hdr) && !memcmp(hdr.e_ident, ELFMAG, SELFMAG) &&
            hdr.e_ident[EI_CLASS] == ELFCLASS64 && hdr.e_ident[EI_DATA] == ELFDATA2LSB &&
            hdr.e_machine == EM_AARCH64 && hdr.e_type == ET_DYN && hdr.e_entry == ENTRY &&
            hdr.e_phentsize == sizeof(Elf64_Phdr) && hdr.e_phnum && hdr.e_phnum <= 32 &&
            hdr.e_phoff <= (unsigned long)st.st_size - hdr.e_phnum * sizeof(Elf64_Phdr),
            "ELF header vs device file");
    Elf64_Phdr ph;
    require(pread(file, &ph, sizeof ph, hdr.e_phoff) == sizeof ph &&
            ph.p_type == PT_LOAD && ph.p_flags == (PF_R | PF_X) && !ph.p_offset &&
            !ph.p_vaddr && ph.p_filesz == RX_BYTES && ph.p_memsz == RX_BYTES,
            "4.00 first PT_LOAD");
    printf("pid=%s base=%#lx page=%ld ELF=7f454c46 phoff=%#lx phnum=%u header=file\n",
           argv[1], base, sysconf(_SC_PAGESIZE), (unsigned long)hdr.e_phoff, hdr.e_phnum);
    /* Fixed, file-backed, non-writable sites only. No fallback to ptrace or /dev/mem. */
    static const unsigned long offsets[] = {ENTRY, 0x2000000, 0x4000000};
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; ++i) {
        unsigned char live[16], ref[16];
        unsigned long off = offsets[i];
        require(off <= RX_BYTES - sizeof live &&
                pread(mem, live, sizeof live, base + off) == sizeof live &&
                pread(file, ref, sizeof ref, off) == sizeof ref &&
                !memcmp(live, ref, sizeof live), "RX sample vs device file");
        printf("%#lx ", off);
        for (size_t j = 0; j < sizeof live; ++j) printf("%02x", live[j]);
        puts("");
    }
    require(rx_base(proc, &st) == base, "stable mapping");
    close(mem);
    close(file);
    close(proc);
    return 0;
}
