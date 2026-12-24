#include "a9m3/internal.h"
#include "pilot_internal.h"
#include <assert.h>
#include <string.h>

static unsigned calls, dma_writes, uipc_probes, uipc_sends, uipc_resets;
static int fail, fail_write, corrupt_readback, uipc_unavailable;
static uint8_t sim_data[4096], sim_code[4096];
enum { SIM_DATA = 0x01374000u, SIM_CODE = 0x00700000u };

PilotStatus a9m3_dma_read(uint64_t a, void *out, size_t n)
{
    assert(a9m3_cp_allowed(a,n));
    ++calls;
    if (fail) return PILOT_STATUS_IO;
    if (a >= SIM_DATA && a + n <= SIM_DATA + sizeof sim_data) {
        memcpy(out, sim_data + (a - SIM_DATA), n);
    } else if (a >= SIM_CODE && a + n <= SIM_CODE + sizeof sim_code) {
        memcpy(out, sim_code + (a - SIM_CODE), n);
    } else {
        memset(out, 0x17, n);
    }
    return PILOT_STATUS_OK;
}

PilotStatus a9m3_dma_write(uint64_t a, const void *in, size_t n)
{
    assert(a >= SIM_DATA && a + n <= SIM_DATA + sizeof sim_data);
    ++dma_writes;
    if (fail_write) return PILOT_STATUS_IO;
    memcpy(sim_data + (a - SIM_DATA), in, n);
    if (corrupt_readback) sim_data[a - SIM_DATA] ^= 0xff;
    return PILOT_STATUS_OK;
}

PilotStatus a9m3_uipc_send_v4(uint32_t addr, const uint8_t *data, uint32_t size,
                              uint32_t *cp_res_out)
{
    if (size == 0u) {
        ++uipc_probes;
        if (uipc_unavailable) {
            if (cp_res_out) *cp_res_out = 0u;
            return PILOT_STATUS_UNSUPPORTED;
        }
        if (cp_res_out) *cp_res_out = 7u; /* PILOT_CP_PATCH_BAD_WIDTH */
        return PILOT_STATUS_RANGE;
    }
    assert(data && size <= 2048u && addr >= SIM_CODE && addr + size <= SIM_CODE + sizeof sim_code);
    ++uipc_sends;
    if (fail_write) return PILOT_STATUS_IO;
    memcpy(sim_code + (addr - SIM_CODE), data, size);
    if (corrupt_readback) sim_code[addr - SIM_CODE] ^= 0xff;
    if (cp_res_out) *cp_res_out = 0u;
    return PILOT_STATUS_OK;
}

void a9m3_uipc_reset(void)
{
    ++uipc_resets;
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
static void phys_write_test(const PilotCpMemApi *cp)
{
    uint8_t next[4096], old[4096], out[4096];
    memset(sim_data, 0x17, sizeof sim_data);
    memset(sim_code, 0x17, sizeof sim_code);
    memset(old, 0x17, sizeof old);
    memset(next, 0x17, sizeof next);
    dma_writes = uipc_probes = uipc_sends = 0;
    fail = fail_write = corrupt_readback = uipc_unavailable = 0;

    /* 1. DATA write only: DATA enabled, CODE still DISABLED, Boot/RO rejected with RANGE */
    a9m3_cp_set_write_flags(PILOT_A9M3_CP_DATA_WRITE);
    assert(cp->write(0x108000, next, 1) == PILOT_STATUS_RANGE);
    assert(cp->write(0xccc000, next, 1) == PILOT_STATUS_RANGE);
    assert(cp->write(SIM_CODE, next, 1) == PILOT_STATUS_DISABLED);
    assert(cp->write_async(SIM_CODE, next, 1, rejected, NULL) == PILOT_STATUS_DISABLED);

    /* Identical write skips DMA write completely */
    assert(cp->write(SIM_DATA, next, 16) == PILOT_STATUS_OK && dma_writes == 0);
    /* Sparse diff write splits into 2 contiguous DMA writes */
    next[0] = 0x21; next[1] = 0x22; next[10] = 0x33;
    assert(cp->patch(SIM_DATA, old, next, 16) == PILOT_STATUS_OK && dma_writes == 2);
    assert(cp->read(SIM_DATA, out, 16) == PILOT_STATUS_OK && memcmp(out, next, 16) == 0);
    /* Stale expected returns CONFLICT without touching DMA */
    assert(cp->patch(SIM_DATA, old, next, 16) == PILOT_STATUS_CONFLICT && dma_writes == 2);

    /* Readback mismatch returns IO and disarms physical CP until re-enabled */
    corrupt_readback = 1;
    assert(cp->write(SIM_DATA, old, 4) == PILOT_STATUS_IO);
    assert(cp->read(SIM_DATA, out, 4) == PILOT_STATUS_DISABLED);
    corrupt_readback = 0;
    a9m3_cp_enable(0);
    a9m3_cp_enable(1);

    /* 2. CODE write via UIPC v4: probe -> 4096 B split into 2 x 2048 B frames + readback */
    a9m3_cp_set_write_flags(PILOT_A9M3_CP_CODE_WRITE);
    assert(cp->write(SIM_DATA, next, 1) == PILOT_STATUS_DISABLED);
    memset(old, 0x17, sizeof old);
    memset(next, 0x55, 2048);
    memset(next + 2048, 0xaa, 2048);
    assert(cp->patch(SIM_CODE, old, next, 4096) == PILOT_STATUS_OK);
    assert(uipc_probes == 1 && uipc_sends == 2);
    assert(cp->read(SIM_CODE, out, 4096) == PILOT_STATUS_OK && memcmp(out, next, 4096) == 0);
    /* Same bytes shortcut without sending UIPC packets */
    assert(cp->write(SIM_CODE, next, 4096) == PILOT_STATUS_OK && uipc_sends == 2);
    /* Single trailing byte diff sends only 1 compact frame */
    next[2048] = 0x77;
    assert(cp->write(SIM_CODE, next, 2049) == PILOT_STATUS_OK && uipc_sends == 3);
    assert(sim_code[2048] == 0x77);

    /* Unavailable OSAL/UIPC returns UNSUPPORTED without breaking DMA reads */
    a9m3_cp_set_write_flags(PILOT_A9M3_CP_CODE_WRITE);
    uipc_unavailable = 1;
    next[0] ^= 1;
    assert(cp->write(SIM_CODE, next, 4) == PILOT_STATUS_UNSUPPORTED);
    assert(cp->read(SIM_CODE, out, 4) == PILOT_STATUS_OK);
    uipc_unavailable = 0;

    /* 3. Full CP_WRITE async queue (DATA + CODE + CONFLICT) + clean drain on close */
    a9m3_cp_set_write_flags(PILOT_A9M3_CP_WRITE);
    memset(sim_data, 0x10, 64);
    memset(sim_code, 0x20, 64);
    uint8_t d_exp[16], d_new[16], c_exp[16], c_new[16];
    memset(d_exp, 0x10, 16); memset(d_new, 0x91, 16);
    memset(c_exp, 0x20, 16); memset(c_new, 0x92, 16);
    completed = ready = release_worker = 0;
    assert(!cp->write_async(SIM_DATA, d_new, 16, complete, &results[0]));
    lock(&barrier);
    while (!ready) wait_cond(&event, &barrier);
    assert(!cp->patch_async(SIM_CODE, c_exp, c_new, 16, complete, &results[1]));
    assert(!cp->patch_async(SIM_CODE, c_exp, c_new, 16, complete, &results[2]));
    memset(d_new, 0, 16); memset(c_new, 0, 16);
    release_worker = 1;
    wake(&event);
    unlock(&barrier);
    a9m3_cp_enable(0);
    assert(completed == 3 && results[0] == PILOT_STATUS_OK &&
           results[1] == PILOT_STATUS_OK && results[2] == PILOT_STATUS_CONFLICT);
    assert(sim_data[0] == 0x91 && sim_code[0] == 0x92);
    assert(uipc_resets >= 2);

    /* Restore clean state for subsequent checks */
    memset(sim_data, 0x17, sizeof sim_data);
    memset(sim_code, 0x17, sizeof sim_code);
    a9m3_cp_enable(1);
}

int main(void)
{
    memset(sim_data, 0x17, sizeof sim_data);
    memset(sim_code, 0x17, sizeof sim_code);
    const PilotCpMemApi *cp = &a9m3_cp_api;
    unsigned char buf[4097] = {0};
    assert(cp->read(0x128000,buf,1) == PILOT_STATUS_DISABLED);
    a9m3_cp_enable(1);
    record_test(cp);
    queued_test(cp,0);
    queued_test(cp,1);
    queued_test(cp,0);
    phys_write_test(cp);
    calls = 0;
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
