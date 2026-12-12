#define _GNU_SOURCE
#include "pilot_a9m3.h"
#include <assert.h>
#include <dlfcn.h>
#include <gnu/libc-version.h>
#include <link.h>
#include <stdio.h>
#include <string.h>

struct image {
    const PilotApi *api;
    uintptr_t base, relro;
    unsigned loads, protected;
};

static int inspect(struct dl_phdr_info *i, size_t size, void *ctx)
{
    (void)size;
    if (!i->dlpi_name || strcmp(i->dlpi_name,"./pilot-fixture.so")) return 0;
    struct image *im = ctx;
    assert(!im->base && i->dlpi_addr);
    im->base = i->dlpi_addr;
    for (unsigned j = 0; j < i->dlpi_phnum; ++j) {
        const ElfW(Phdr) *ph = i->dlpi_phdr + j;
        uintptr_t va = ph->p_vaddr, end = va + ph->p_memsz;
        if (ph->p_type == PT_GNU_RELRO && im->relro >= im->base + va &&
            im->relro + 4 <= im->base + end) im->protected++;
        if (ph->p_type != PT_LOAD) continue;
        unsigned char b[2];
        assert(end > va && !im->api->memory_read(va,b,1));
        assert(b[0] == *(unsigned char *)(im->base + va));
        assert(!im->api->memory_read(end-1,b,1));
        assert(b[0] == *(unsigned char *)(im->base + end-1));
        assert(im->api->memory_read(end-1,b,2) == PILOT_STATUS_RANGE);
        printf("LOAD %lx..%lx flags=%x bounds OK\n",va,end,ph->p_flags);
        im->loads++;
    }
    return 0;
}

static void perms(uintptr_t addr, const char *want)
{
    FILE *f = fopen("/proc/self/maps","r");
    char line[512], p[5];
    unsigned long lo, hi;
    assert(f);
    while (fgets(line,sizeof line,f)) {
        if (sscanf(line,"%lx-%lx %4s",&lo,&hi,p)==3 && lo<=addr && addr+4<=hi) {
            assert(!strcmp(p,want) && strstr(line,"/pilot-fixture.so"));
            fclose(f);
            return;
        }
    }
    assert(0);
}

int main(void)
{
    setbuf(stdout,NULL);
    printf("glibc %s\n",gnu_get_libc_version());
    void *lib = dlopen("./libpilot_a9m3.so",RTLD_NOW|RTLD_LOCAL);
    if (!lib) { puts(dlerror()); return 1; }
    const PilotApi *(*start)(unsigned) = dlsym(lib,"pilot_a9m3_open");
    void (*stop)(void) = dlsym(lib,"pilot_a9m3_close");
    unsigned flags = PILOT_A9M3_PRIVATE_FIXTURE | PILOT_A9M3_AP_PATCH;
    assert(start && stop && !start(flags));
    void *fixture = dlopen("./pilot-fixture.so",RTLD_NOW|RTLD_LOCAL);
    if (!fixture) { puts(dlerror()); return 1; }
    unsigned (*value)(void) = dlsym(fixture,"fixture_value");
    volatile unsigned *data = dlsym(fixture,"fixture_relro");
    void *rw = dlsym(fixture,"fixture_rw");
    const PilotApi *api = start(flags);
    assert(api && api->abi_version == PILOT_ABI_VERSION && value && data && rw);
    struct image im = {.api=api,.relro=(uintptr_t)data};
    assert(!dl_iterate_phdr(inspect,&im) && im.loads>=2 && im.protected==1);
    uintptr_t rx = (uintptr_t)value, ro = (uintptr_t)data;
    perms((uintptr_t)rw,"rw-p");
    unsigned old, next = 0x52800540u; /* mov w0,#42 */
    perms(rx,"r-xp");
    assert(!api->memory_read(rx-im.base,&old,4) && old==0x52800220u && value()==17);
    assert(api->memory_patch(rx-im.base,&next,&old,4)==PILOT_STATUS_CONFLICT);
    assert(value()==17 && !api->memory_patch(rx-im.base,&old,&next,4));
    perms(rx,"r-xp");
    assert(value()==42);
    assert(!api->memory_patch(rx-im.base,&next,&old,4));
    perms(rx,"r-xp");
    assert(value()==17);
    puts("RX r-xp 17 -> 42 -> 17 conflict OK");
    perms(ro,"r--p");
    next = 0x89abcdef;
    assert(!api->memory_read(ro-im.base,&old,4) && old==0x12345678);
    assert(!api->memory_patch(ro-im.base,&old,&next,4) && *data==next);
    perms(ro,"r--p");
    assert(api->memory_patch(ro-im.base,&old,&old,4)==PILOT_STATUS_CONFLICT && *data==next);
    assert(!api->memory_patch(ro-im.base,&next,&old,4) && *data==old);
    perms(ro,"r--p");
    puts("GNU_RELRO r--p 12345678 -> 89abcdef -> 12345678 conflict OK");
    stop();
    assert(!dlclose(fixture) && !dlclose(lib));
    printf("dlopen OK loads=%u\n",im.loads);
    return 0;
}
