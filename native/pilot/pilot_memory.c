#define _GNU_SOURCE
#include "pilot_internal.h"
#include <string.h>
#ifndef _WIN32
#include <sys/mman.h>
#include <link.h>
#endif

/* One OS allocation per logical segment: protection changes never include
 * unrelated data on hosts whose page size is larger than the logical span. */
static uint8_t *ro, *rw;
static int healthy, ro_writable;
static Mutex ap_lock = MUTEX_INIT;
#ifdef PILOT_TESTING
static int fail_protect;
int pilot_ap_test_protect(int fail_next)
{
    lock(&ap_lock); fail_protect = fail_next; int r = ro_writable; unlock(&ap_lock); return r;
}
#endif
static uint8_t *new_segment(void)
{
#ifdef _WIN32
    return VirtualAlloc(NULL,PILOT_AP_BYTES,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
#else
    void *p = mmap(NULL,PILOT_AP_BYTES,PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_PRIVATE,-1,0);
    return p == MAP_FAILED ? NULL : p;
#endif
}
static void free_segment(uint8_t *p)
{
    if (!p) return;
#ifdef _WIN32
    VirtualFree(p,0,MEM_RELEASE);
#else
    munmap(p,PILOT_AP_BYTES);
#endif
}
static int protect_ro(int writable)
{
#ifdef PILOT_TESTING
    if (fail_protect == (writable ? 1 : 2)) { fail_protect = 0; return 0; }
#endif
#ifdef _WIN32
    DWORD old;
    if (!VirtualProtect(ro,PILOT_AP_BYTES,writable ? PAGE_READWRITE : PAGE_READONLY,&old)) return 0;
#else
    if (mprotect(ro,PILOT_AP_BYTES,PROT_READ | (writable ? PROT_WRITE : 0))) return 0;
#endif
    ro_writable = writable;
    return 1;
}
int pilot_ap_open(void)
{
    ro = new_segment(); rw = new_segment();
    if (!ro || !rw || !protect_ro(0)) { pilot_ap_close(); return 0; }
    healthy = 1;
    return 1;
}
void pilot_ap_close(void)
{
    healthy = 0; free_segment(ro); free_segment(rw); ro = rw = NULL;
}
static uint8_t *resolve(uintptr_t a, size_t n, int *is_ro)
{
    *is_ro = a < PILOT_AP_RW;
    uintptr_t base = *is_ro ? PILOT_AP_RO : PILOT_AP_RW;
    if (a < base || n > PILOT_AP_BYTES || a-base > PILOT_AP_BYTES-n) return NULL;
    return (*is_ro ? ro : rw) + (a-base);
}
PilotStatus pilot_ap_read(uintptr_t a, void *out, size_t n)
{
    if (!out || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    if (n > 4096) return PILOT_STATUS_RANGE;
    int is_ro; lock(&ap_lock);
    uint8_t *p = healthy ? resolve(a,n,&is_ro) : NULL;
    PilotStatus rc = !healthy ? PILOT_STATUS_DISABLED : !p ? PILOT_STATUS_RANGE : PILOT_STATUS_OK;
    if (p) memcpy(out,p,n);
    unlock(&ap_lock); return rc;
}
PilotStatus pilot_ap_patch(uintptr_t a, const void *old, const void *next, size_t n)
{
    if (!old || !next || !n || n > 64) return PILOT_STATUS_INVALID_ARGUMENT;
    lock(&ap_lock);
    int is_ro; uint8_t *p = healthy ? resolve(a,n,&is_ro) : NULL;
    PilotStatus rc = PILOT_STATUS_OK;
    if (!healthy) rc = PILOT_STATUS_DISABLED;
    else if (!p) rc = PILOT_STATUS_RANGE;
    else if (memcmp(p,old,n)) rc = PILOT_STATUS_CONFLICT;
    else if (memcmp(p,next,n)) {
        if (is_ro && !protect_ro(1)) rc = PILOT_STATUS_SYSTEM;
        else {
            memcpy(p,next,n);
            __builtin___clear_cache((char *)p,(char *)p+n);
            if (is_ro && !protect_ro(0)) {
                /* Revoke the private mappings rather than leave a writable page. */
                pilot_ap_close(); rc = PILOT_STATUS_SYSTEM;
            }
        }
    }
    unlock(&ap_lock); return rc;
}

#ifndef _WIN32
struct loads { PilotLoad *out; size_t cap, used; unsigned matches; };
static int visit(struct dl_phdr_info *i, size_t bytes, void *arg)
{
    (void)bytes;
    struct loads *q = arg;
    if (!i->dlpi_name) return 0;
    const char *s = strrchr(i->dlpi_name,'/');
    if (strcmp(s ? s+1 : i->dlpi_name,"appFw.so")) return 0;
    ++q->matches;
    for (size_t j=0; j<i->dlpi_phnum; ++j) {
        const ElfW(Phdr) *p = i->dlpi_phdr+j;
        if (p->p_type != PT_LOAD || !(p->p_flags & PF_R)) continue;
        if (q->used < q->cap) q->out[q->used] = (PilotLoad){p->p_vaddr,p->p_memsz,p->p_filesz,p->p_offset,p->p_flags};
        ++q->used;
    }
    return 0;
}
#endif
PilotStatus pilot_appfw_loads(PilotLoad *out, size_t capacity, size_t *count)
{
    if (!count || (!out && capacity)) return PILOT_STATUS_INVALID_ARGUMENT;
    *count = 0;
#ifdef _WIN32
    return PILOT_STATUS_UNSUPPORTED;
#else
    struct loads q = {out,capacity,0,0};
    dl_iterate_phdr(visit,&q);
    if (!q.matches) return PILOT_STATUS_NOT_FOUND;
    if (q.matches != 1) return PILOT_STATUS_CONFLICT;
    *count = q.used;
    return q.used > capacity ? PILOT_STATUS_RANGE : PILOT_STATUS_OK;
#endif
}
