#include "a9m3/internal.h"
#include "pilot_internal.h"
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
static unsigned records;
static PilotStatus record(void *out, const void *old, const void *next, size_t n, uint32_t offset)
{
    static unsigned char storage[PILOT_CP_RECORD_BYTES];
    assert(offset < sizeof storage && n <= sizeof storage - offset);
    unsigned char *data = storage + offset;
    ++records;
    if (fail) return PILOT_STATUS_IO;
    if (old && memcmp(old,data,n)) return PILOT_STATUS_CONFLICT;
    if (out) memcpy(out,data,n);
    else memcpy(data,next,n);
    return PILOT_STATUS_OK;
}
static void record_test(const PilotCpMemApi *cp)
{
    uint64_t key=PILOT_CP_RECORD_KEY;
    unsigned char a[1024]={7}, b[1024]={9}, out[1024];
    assert(cp->write(key,a,1)==PILOT_STATUS_DISABLED);
    a9m3_cp_record_bind(record);
    assert(cp->write(key+4096,a,1)==PILOT_STATUS_RANGE);
    assert(cp->read(key,out,4097)==PILOT_STATUS_RANGE);
    assert(cp->patch(key+4095,a,b,2)==PILOT_STATUS_RANGE);
    assert(cp->read(key+1,out,SIZE_MAX)==PILOT_STATUS_RANGE);
    assert(cp->read(key,NULL,1)==PILOT_STATUS_INVALID_ARGUMENT);
    assert(cp->patch(key,NULL,b,1)==PILOT_STATUS_INVALID_ARGUMENT);
    assert(cp->write(key,a,0)==PILOT_STATUS_INVALID_ARGUMENT);
    assert(cp->write_async(key+3072,a,1025,rejected,NULL)==PILOT_STATUS_RANGE);
    assert(cp->patch_async(key+4095,a,b,2,rejected,NULL)==PILOT_STATUS_RANGE);
    assert(cp->patch_async(key,NULL,b,1,rejected,NULL)==PILOT_STATUS_INVALID_ARGUMENT);
    assert(cp->write(0x1374000,a,1)==PILOT_STATUS_DISABLED && !records);
    assert(!cp->write(key,a,sizeof a));
    assert(cp->patch(key,b,a,1)==PILOT_STATUS_CONFLICT);
    assert(!cp->patch(key,a,b,1));
    assert(!cp->read(key,out,sizeof out) && !memcmp(out,b,sizeof out));
    fail=1;
    assert(cp->write(key,b,1)==PILOT_STATUS_IO);
    assert(cp->write(key,b,1)==PILOT_STATUS_DISABLED && records==5 && !calls);
    fail=0;
    a9m3_cp_record_bind(record);
    a9m3_cp_enable(0);
    a9m3_cp_enable(1);
    assert(cp->read(key,out,1)==PILOT_STATUS_DISABLED);
}
static Mutex barrier = MUTEX_INIT;
static Cond event = COND_INIT;
static unsigned ready, release_worker, completed;
static PilotStatus results[17];
static void complete(PilotStatus status, void *user)
{
    lock(&barrier);
    assert(completed < 17 && user == &results[completed]);
    results[completed++] = status;
    if (completed == 1) {
        ready = 1;
        wake(&event);
        while (!release_worker) wait_cond(&event, &barrier);
    }
    unlock(&barrier);
}
static void queued_test(const PilotCpMemApi *cp, int inject_io)
{
    const uint64_t key = PILOT_CP_RECORD_KEY + 1023;
    unsigned char a[3073] = {23}, b[3073] = {42};
    assert(cp->write_async(key,a,1,rejected,NULL) == PILOT_STATUS_DISABLED);
    a9m3_cp_record_bind(record);
    completed = ready = release_worker = 0;
    unsigned before = records;
    assert(!cp->write_async(key,a,sizeof a,complete,&results[0]));
    lock(&barrier);
    while (!ready) wait_cond(&event,&barrier);
    /* Hold the first callback to make all remaining queue slots deterministic. */
    assert(!cp->patch_async(key,a,b,sizeof a,complete,&results[1]));
    assert(!cp->patch_async(key,a,b,sizeof a,complete,&results[2]));
    for (unsigned i=3;i<17;i++) {
        b[0] = (unsigned char)i;
        assert(!cp->write_async(key,b,sizeof b,complete,&results[i]));
    }
    assert(cp->write_async(key,b,1,rejected,NULL)==PILOT_STATUS_SYSTEM);
    memset(a,0,sizeof a);
    memset(b,0,sizeof b);
    fail = inject_io;
    release_worker = 1;
    wake(&event);
    unlock(&barrier);
    a9m3_cp_enable(0); /* must join the worker even after an IO fault */
    fail = 0;
    assert(completed==17 && results[0]==PILOT_STATUS_OK);
    if (inject_io) {
        assert(results[1]==PILOT_STATUS_IO && records==before+2);
        for (unsigned i=2;i<17;i++) assert(results[i]==PILOT_STATUS_DISABLED);
    } else {
        for (unsigned i=1;i<17;i++) assert(results[i]==(i==2 ? PILOT_STATUS_CONFLICT : PILOT_STATUS_OK));
        assert(records==before+17 && !record(a,NULL,NULL,sizeof a,1023) && a[0]==16);
    }
    assert(!calls && cp->write_async(key,b,1,rejected,NULL)==PILOT_STATUS_DISABLED);
    a9m3_cp_enable(1);
}
int main(void)
{
    const PilotCpMemApi *cp = &a9m3_cp_api;
    unsigned char buf[4097] = {0};
    assert(cp->read(0x128000,buf,1) == PILOT_STATUS_DISABLED);
    a9m3_cp_enable(1);
    record_test(cp);
    queued_test(cp,0);
    queued_test(cp,1);
    queued_test(cp,0);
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
