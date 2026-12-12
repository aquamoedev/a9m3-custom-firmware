#include "a9m3/internal.h"
#include <assert.h>
#include <string.h>

static unsigned calls;
static int fail;
PilotStatus a9m3_dma_read(uint64_t a, void *out, size_t n)
{
    assert(a9m3_cp_allowed(a,n));
    ++calls;
    if (fail) return PILOT_STATUS_IO;
    memset(out, 0x17, n);
    return PILOT_STATUS_OK;
}
static void rejected(PilotStatus status, void *user)
{
    (void)status; (void)user;
    assert(0);
}
int main(void)
{
    const PilotCpMemApi *cp = &a9m3_cp_api;
    unsigned char buf[4097] = {0};
    assert(cp->read(0x128000,buf,1) == PILOT_STATUS_DISABLED);
    a9m3_cp_enable(1);
    const uint64_t blocked[] = {0x107fff,0x108398,0x1086d0,0x108f20,0x109fff,0x10a000,
        0x112000,0x127fff,0x245cca,0x2b7048,0x384b58,0x38749c,0x38e2ac,0x482f70,0x4839ae,
        0x670aac,0x7ab8b4,0x95c99a,0xb6e938,0xb70c9c,0xccb8f0,0xccbfff,0xd006a4,0xd02723,
        0x115114c,0x1373db8,0x1373fff,0x14afc78,0x14b1000,0x14efc58,0x1c40000,0xd0220000,
        UINT64_MAX,0x100128000ULL};
    for (size_t i=0; i<sizeof blocked/sizeof *blocked; ++i) {
        uint64_t a=blocked[i];
        assert(cp->read(a,buf,1)==PILOT_STATUS_RANGE);
        assert(cp->write(a,buf,1)==PILOT_STATUS_RANGE);
        assert(cp->patch(a,buf,buf,1)==PILOT_STATUS_RANGE);
        assert(cp->write_async(a,buf,1,rejected,NULL)==PILOT_STATUS_RANGE);
        assert(cp->patch_async(a,buf,buf,1,rejected,NULL)==PILOT_STATUS_RANGE);
    }
    assert(cp->read(0x128000,NULL,1)==PILOT_STATUS_INVALID_ARGUMENT);
    assert(cp->read(0x128000,buf,0)==PILOT_STATUS_INVALID_ARGUMENT);
    assert(cp->read(0x128000,buf,SIZE_MAX)==PILOT_STATUS_RANGE);
    assert(cp->read(0xd006a3,buf,2)==PILOT_STATUS_RANGE);
    assert(cp->read(0x14afc77,buf,2)==PILOT_STATUS_RANGE);
    assert(cp->patch(0x128000,NULL,buf,1)==PILOT_STATUS_INVALID_ARGUMENT);
    assert(!calls);
    const uint32_t valid[]={0x108000,0x108397,0x128000,0xccb8ef,0xccc000,0xd006a3,0xd02724,
                            0x1373db7,0x1374000,0x14afc77};
    for (size_t i=0; i<sizeof valid/sizeof *valid; ++i) {
        uint64_t a=valid[i];
        assert(cp->read(a,buf,1)==0 && buf[0]==0x17);
        assert(cp->write(a,buf,1)==PILOT_STATUS_DISABLED);
        assert(cp->patch(a,buf,buf,1)==PILOT_STATUS_DISABLED);
        assert(cp->write_async(a,buf,1,rejected,NULL)==PILOT_STATUS_DISABLED);
        assert(cp->patch_async(a,buf,buf,1,rejected,NULL)==PILOT_STATUS_DISABLED);
        assert(calls==i+1);
    }
    assert(cp->read(0x128000,buf,4096)==0 && buf[4095]==0x17 && !buf[4096]);
    fail=1;
    assert(cp->read(0x128000,buf,32)==PILOT_STATUS_IO);
    assert(cp->read(0x128000,buf,32)==PILOT_STATUS_DISABLED);
    assert(calls==sizeof valid/sizeof *valid+2);
    return 0;
}
