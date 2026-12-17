#define _GNU_SOURCE
#include "internal.h"
#include <link.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#ifdef PILOT_PAIRED_RECORD
#include <pilot_record_binding.h>
#endif

enum { PAGE = 4096, MAX_LOADS = 32, PATCH_MAX = 64 };
struct segment { uintptr_t start, end; };
struct layout {
    uintptr_t base;
    struct segment load[MAX_LOADS];
    unsigned count, matches, fixture;
    PilotRecordCall record;
};
static struct layout app;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static int opened, writable, fault;

/* The loader may keep its own copy of the PHDRs (extended appFw relocates
 * them). Copy ranges, never keep pointers into dl_phdr_info. */
static int collect(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    struct layout *l = data;
    const char *name = info->dlpi_name;
    if (!name) return 0;
    if (l->fixture) {
        if (strcmp(name, "./pilot-fixture.so")) return 0;
    } else if (strcmp(name, "/usr/lib/appFw.so") && strcmp(name, "appFw.so")) return 0;
    if (++l->matches != 1 || !info->dlpi_phdr || !info->dlpi_addr) return 1;
    l->base = info->dlpi_addr;
    for (unsigned i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_R) || !ph->p_memsz) continue;
        uintptr_t va = ph->p_vaddr;
        if (l->count == MAX_LOADS || ph->p_filesz > ph->p_memsz || va > UINTPTR_MAX-l->base ||
            ph->p_memsz > UINTPTR_MAX-l->base-va || (l->count && va < l->load[l->count-1].end))
            return 1;
        l->load[l->count++] = (struct segment){va, va + ph->p_memsz};
#ifdef PILOT_RECORD_ENTRY
        /* Both constants come from this build's own paired AP ELF. Standalone
         * tools never bind a record service. Require the exact implementation. */
        if (!l->fixture && ph->p_flags == (PF_R | PF_X) &&
            PILOT_RECORD_ENTRY >= va && PILOT_RECORD_ID >= va &&
            PILOT_RECORD_ENTRY - va + sizeof pilot_record_text <= ph->p_filesz &&
            PILOT_RECORD_ID - va + sizeof pilot_record_id <= ph->p_filesz &&
            !memcmp((const void *)(l->base + PILOT_RECORD_ID), pilot_record_id, sizeof pilot_record_id) &&
            !memcmp((const void *)(l->base + PILOT_RECORD_ENTRY), pilot_record_text, sizeof pilot_record_text))
            l->record = (PilotRecordCall)(l->base + PILOT_RECORD_ENTRY);
#endif
    }
    if (l->fixture) return l->count < 2;
    /* Both known 4.00 layouts share these two loads. */
    return l->count < 2 || l->load[0].start || l->load[0].end != 0x4978d7d ||
           l->load[1].start != 0x4989158 || l->load[1].end != 0x9573500;
}

/* Actual page permissions take precedence over p_flags (GNU_RELRO and
 * anonymous BSS). Never infer write permission from the enclosing LOAD. */
static int protection(uintptr_t page)
{
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return -1;
    char line[512], perm[5];
    unsigned long start, end;
    int prot = -1;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%lx-%lx %4s", &start, &end, perm) != 3 || start > page ||
            page >= end || end-page < PAGE) continue;
        if (perm[0] == 'r' && perm[3] == 'p')
            prot = PROT_READ | (perm[1]=='w' ? PROT_WRITE : 0) | (perm[2]=='x' ? PROT_EXEC : 0);
        break;
    }
    fclose(f);
    return prot;
}

struct access_plan { unsigned char *ptr; uintptr_t first; int prot[2]; unsigned pages; };
static PilotStatus plan(uintptr_t va, size_t n, struct access_plan *p)
{
    if (!opened || fault) return PILOT_STATUS_DISABLED;
    if (!app.count) return PILOT_STATUS_NOT_FOUND;
    for (unsigned i = 0; i < app.count; ++i) {
        struct segment s = app.load[i];
        if (va < s.start || va >= s.end || n > s.end-va) continue;
        uintptr_t addr = app.base + va;
        p->ptr = (unsigned char *)addr;
        p->first = addr & ~(uintptr_t)(PAGE-1);
        p->pages = 1 + (addr - p->first + n - 1) / PAGE;
        for (unsigned j = 0; j < p->pages; ++j) {
            p->prot[j] = protection(p->first + PAGE*j);
            if (p->prot[j] < 0) return PILOT_STATUS_SYSTEM;
        }
        return PILOT_STATUS_OK;
    }
    return PILOT_STATUS_RANGE;
}

static PilotStatus ap_read(uintptr_t va, void *out, size_t n)
{
    if (!out || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    if (n > PAGE) return PILOT_STATUS_RANGE;
    pthread_mutex_lock(&mutex);
    struct access_plan p;
    PilotStatus rc = plan(va, n, &p);
    if (!rc) memcpy(out, p.ptr, n);
    pthread_mutex_unlock(&mutex);
    return rc;
}

static PilotStatus apply(struct access_plan *p, const void *expected, const void *next, size_t n)
{
    if (!writable) return PILOT_STATUS_DISABLED;
    if (memcmp(p->ptr, expected, n)) return PILOT_STATUS_CONFLICT;
    if (!memcmp(p->ptr, next, n)) return PILOT_STATUS_OK;
    unsigned char copy[PATCH_MAX];
    memcpy(copy, next, n);
    unsigned prepared = 0;
    PilotStatus rc = PILOT_STATUS_SYSTEM;
    for (; prepared < p->pages; ++prepared) {
        if (p->prot[prepared] == (PROT_READ | PROT_WRITE)) continue;
        if (mprotect((void *)(p->first + prepared*PAGE), PAGE, PROT_READ | PROT_WRITE))
            goto restore;
    }
    memcpy(p->ptr, copy, n);
    __builtin___clear_cache((char *)p->ptr, (char *)p->ptr + n);
    rc = PILOT_STATUS_OK;
restore:
    while (prepared) {
        unsigned j = --prepared;
        if (p->prot[j] != (PROT_READ | PROT_WRITE) &&
            mprotect((void *)(p->first + j*PAGE), PAGE, p->prot[j])) {
            fault = 1; /* appFw is not ours to unmap. Do not reopen after this. */
            rc = PILOT_STATUS_SYSTEM;
        }
    }
    return rc;
}
static PilotStatus ap_patch(uintptr_t va, const void *expected, const void *next, size_t n)
{
    if (!expected || !next || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    if (n > PATCH_MAX) return PILOT_STATUS_RANGE;
    pthread_mutex_lock(&mutex);
    struct access_plan p;
    PilotStatus rc = plan(va, n, &p);
    if (!rc) rc = apply(&p, expected, next, n);
    pthread_mutex_unlock(&mutex);
    return rc;
}

static PilotApi api = {
    .abi_version = PILOT_ABI_VERSION, .struct_size = sizeof(PilotApi),
    .memory_read = ap_read, .memory_patch = ap_patch, .cp_mem = &a9m3_cp_api,
    .version_string = "ILCE-9M3 4.00 / ABI 2 / CP read-only",
};
static const PilotApi *publish(struct layout *l, unsigned flags)
{
    int record = !!(flags & PILOT_A9M3_CP_RECORD);
    unsigned cp_write = flags & PILOT_A9M3_CP_WRITE;
    unsigned allowed = PILOT_A9M3_AP_PATCH | PILOT_A9M3_CP_RECORD | PILOT_A9M3_CP_WRITE;
    if (opened || fault || (flags & ~allowed) ||
        (record && (!l->record || l->fixture)) || sysconf(_SC_PAGESIZE) != PAGE)
        return NULL;
    app = *l;
    writable = flags & PILOT_A9M3_AP_PATCH;
    api.feature_flags = PILOT_FEATURE_CP_MEMORY | (l->count ? PILOT_FEATURE_APPFW_MEMORY : 0);
    if (record) api.feature_flags |= PILOT_FEATURE_CP_RECORD | PILOT_FEATURE_CP_RECORD_ASYNC |
                                     PILOT_FEATURE_CP_RECORD_V2;
    if (cp_write & PILOT_A9M3_CP_DATA_WRITE) api.feature_flags |= PILOT_FEATURE_CP_DATA_WRITE;
    if (cp_write & PILOT_A9M3_CP_CODE_WRITE) api.feature_flags |= PILOT_FEATURE_CP_CODE_WRITE;
    api.version_string = cp_write ? "ILCE-9M3 4.00 / ABI 2 / CP rw"
                       : record   ? "ILCE-9M3 4.00 / ABI 2 / CP record v2"
                                  : "ILCE-9M3 4.00 / ABI 2 / CP read-only";
    a9m3_cp_record_bind(record ? l->record : NULL);
    a9m3_cp_set_write_flags(cp_write);
    a9m3_cp_enable(1);
    opened = 1;
    return &api;
}
const PilotApi *pilot_a9m3_open(unsigned flags)
{
    struct layout l = {.fixture = flags & PILOT_A9M3_PRIVATE_FIXTURE};
    if (dl_iterate_phdr(collect, &l) || (l.fixture && !l.count)) return NULL;
    return publish(&l, flags & ~PILOT_A9M3_PRIVATE_FIXTURE);
}
void pilot_a9m3_close(void)
{
    /* Callbacks can use AP services while the record worker drains. */
    a9m3_cp_enable(0);
    pthread_mutex_lock(&mutex);
    opened = writable = 0;
    app = (struct layout){0};
    pthread_mutex_unlock(&mutex);
}
#ifdef PILOT_A9M3_TEST
const PilotApi *a9m3_test_image(const struct dl_phdr_info *image, unsigned flags)
{
    struct dl_phdr_info info = *image;
    struct layout l = {0};
    if (collect(&info, sizeof info, &l) || !l.count) return NULL;
    return publish(&l, flags);
}
int a9m3_test_protection(uintptr_t addr) { return protection(addr); }
#endif
