/* Static diagnostic. No raw address arguments. Test mappings are private. */
#define _GNU_SOURCE
#include "a9m3/internal.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static void unexpected(PilotStatus status, void *ctx)
{
    (void)status; (void)ctx;
    assert(0);
}
static void negatives(const PilotApi *api)
{
    unsigned char b[4097]={0};
    const PilotCpMemApi *cp=api->cp_mem;
    assert(api->abi_version==2 && api->struct_size==sizeof *api && cp->struct_size==sizeof *cp);
    assert(api->feature_flags==PILOT_FEATURE_CP_MEMORY);
    assert(api->memory_read(0,b,1)==PILOT_STATUS_NOT_FOUND);
    assert(cp->read(0x108f20,b,32)==PILOT_STATUS_RANGE);
    assert(cp->read(0x127fff,b,2)==PILOT_STATUS_RANGE);
    assert(cp->read(0xd006a3,b,2)==PILOT_STATUS_RANGE);
    assert(cp->read(0x14afc77,b,2)==PILOT_STATUS_RANGE);
    assert(cp->read(0x14efc58,b,32)==PILOT_STATUS_RANGE);
    assert(cp->read(UINT64_MAX,b,2)==PILOT_STATUS_RANGE);
    assert(cp->read(0x128000,b,sizeof b)==PILOT_STATUS_RANGE);
    assert(cp->write(0x108f20,b,1)==PILOT_STATUS_RANGE);
    assert(cp->patch(0xd006a4,b,b,1)==PILOT_STATUS_RANGE);
    assert(cp->write(0x1374000,b,1)==PILOT_STATUS_DISABLED);
    assert(cp->patch(0x128000,b,b,1)==PILOT_STATUS_DISABLED);
    assert(cp->write_async(0x1374000,b,1,unexpected,NULL)==PILOT_STATUS_DISABLED);
    assert(cp->patch_async(0x128000,b,b,1,unexpected,NULL)==PILOT_STATUS_DISABLED);
    puts("static loader: no appFw; CP range=-3 write/patch/async=-1");
}

/* Use the actual 4.00 PHDRs with sparse, zero-filled storage. This never
 * maps the camera file writable and never accesses another process. */
static void private_ap(void)
{
    int fd=open("/usr/lib/appFw.so", O_RDONLY|O_NOFOLLOW);
    Elf64_Ehdr h;
    Elf64_Phdr ph[32], loads[6];
    assert(fd>=0 && pread(fd,&h,sizeof h,0)==sizeof h);
    assert(!memcmp(h.e_ident,ELFMAG,SELFMAG) && h.e_machine==EM_AARCH64 && h.e_type==ET_DYN);
    assert(h.e_phnum<=32 && h.e_phentsize==sizeof *ph);
    size_t size=h.e_phnum*sizeof *ph;
    assert(pread(fd,ph,size,h.e_phoff)==(ssize_t)size);
    close(fd);
    unsigned count=0;
    uintptr_t relro=0;
    for (unsigned i=0;i<h.e_phnum;++i) {
        if (ph[i].p_type==PT_GNU_RELRO) relro=(ph[i].p_vaddr+ph[i].p_memsz)&~4095UL;
        if (ph[i].p_type!=PT_LOAD || !(ph[i].p_flags&PF_R)) continue;
        assert(count<6 && ph[i].p_vaddr<0x95f0000 && ph[i].p_memsz<=0x95f0000-ph[i].p_vaddr);
        loads[count++]=ph[i];
    }
    assert((count==2 || count==6) && relro==0x54d3000);
    unsigned char *mem=mmap(NULL,0x95f0000,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(mem!=MAP_FAILED);
    struct dl_phdr_info info={.dlpi_name="/usr/lib/appFw.so",.dlpi_addr=(uintptr_t)mem,
                              .dlpi_phdr=loads,.dlpi_phnum=2};
    const PilotApi *api=a9m3_test_image(&info,0);
    unsigned char b[2]={0}, next[2]={1,2};
    assert(api && api->memory_read(0x9580000,b,1)==PILOT_STATUS_RANGE);
    assert(!mprotect(mem,4096,PROT_READ|PROT_EXEC));
    assert(api->memory_patch(0,b,next,2)==PILOT_STATUS_DISABLED);
    pilot_a9m3_close();
    info.dlpi_phdr=ph; info.dlpi_phnum=h.e_phnum;
    api=a9m3_test_image(&info,PILOT_A9M3_AP_PATCH);
    assert(api && (api->feature_flags&PILOT_FEATURE_APPFW_MEMORY));
    for (unsigned i=0;i<count;++i) {
        uintptr_t va=loads[i].p_vaddr, end=va+loads[i].p_memsz;
        assert(end>va);
        if (i) assert(!mprotect(mem+(va&~4095UL),4096,PROT_READ));
        assert(!mprotect(mem+((end-1)&~4095UL),4096,PROT_READ));
        assert(!api->memory_read(va,b,1) && !api->memory_read(end-1,b,1));
        assert(api->memory_read(end-1,b,2)==PILOT_STATUS_RANGE);
        printf("LOAD %lx..%lx bounds OK\n",(unsigned long)va,(unsigned long)end);
    }
    assert(api->memory_read(UINTPTR_MAX,b,2)==PILOT_STATUS_RANGE);
    assert(api->memory_patch(0,next,b,2)==PILOT_STATUS_CONFLICT);
    assert(!api->memory_patch(0,b,next,2));
    assert(a9m3_test_protection((uintptr_t)mem)==(PROT_READ|PROT_EXEC));
    assert(!mprotect(mem+relro-4096,4096,PROT_READ));
    assert(!mprotect(mem+relro,4096,PROT_READ|PROT_WRITE));
    assert(!api->memory_patch(relro-1,b,next,2));
    assert(!api->memory_read(relro-1,b,2) && !memcmp(b,next,2));
    assert(!api->memory_patch(relro-1,b,next,2));
    assert(a9m3_test_protection((uintptr_t)mem+relro-4096)==PROT_READ);
    assert(a9m3_test_protection((uintptr_t)mem+relro)==(PROT_READ|PROT_WRITE));
    pilot_a9m3_close();
    assert(api->memory_read(0,b,1)==PILOT_STATUS_DISABLED);
    assert(!munmap(mem,0x95f0000));
    printf("private AP: 2/%u LOAD, RX and RELRO/RW restored, conflict OK\n",count);
}
int main(int argc, char **argv)
{
    if (argc==2 && !strcmp(argv[1],"--tail-zero")) {
        PilotStatus rc=a9m3_test_tail();
        printf("tail-zero status=%d\n",rc);
        return rc && rc!=PILOT_STATUS_CONFLICT ? 1 : 0;
    }
    const PilotApi *api=pilot_a9m3_open(0);
    assert(api);
    if (argc==1) {
        negatives(api);
        pilot_a9m3_close();
        private_ap();
        return 0;
    }
    static const uint32_t points[]={0x108000,0x128000,0x700000,0xccb820,0xccb8d0,
        0xccc000,0x1000000,0x1373d98,0x1374000,0x1400000,0x14afc58};
    if (argc!=2) return 2;
    for (size_t i=0;i<sizeof points/sizeof *points;++i) {
        char arg[16];
        snprintf(arg,sizeof arg,"--point-%zu",i);
        if (strcmp(arg,argv[1])) continue;
        unsigned char buf[32];
        PilotStatus rc=api->cp_mem->read(points[i],buf,sizeof buf);
        pilot_a9m3_close();
        printf("CP %08x status=%d ",points[i],rc);
        if (!rc) for (size_t j=0;j<sizeof buf;++j) printf("%02x",buf[j]);
        puts("");
        return rc ? 1 : 0;
    }
    return 2;
}
