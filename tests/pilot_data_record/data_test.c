/* Host-only adapter for the existing offline CP API. No device or CODE backend. */
#include "a9m3/offline.h"
#include "record.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Same logical DATA coordinate as tests/pilot_offline_test.c, used as an array index only. */
enum { SLOT=0x1400000 };
typedef struct {
    TestRecord record;
    unsigned char *dst;
    unsigned stores, reads, fail_at, fail_read, damage;
} Fixture;
static Fixture f;
static const PilotCpMemApi *api;
static unsigned char *visible(void) { return f.record.bank[f.record.generation & 1u]; }
static int fits(uint32_t a, size_t n) {
    return a >= SLOT && n && n <= RECORD_BYTES && a-SLOT <= RECORD_BYTES-n;
}
static PilotStatus load(void *p, uint32_t a, void *out, size_t n) {
    assert(p == &f);
    if (!fits(a,n)) return PILOT_STATUS_RANGE;
    if (++f.reads == f.fail_read) return PILOT_STATUS_IO;
    memcpy(out, f.dst+(a-SLOT), n);
    return PILOT_STATUS_OK;
}
static PilotStatus store(void *p, uint32_t a, const void *value, size_t n) {
    assert(p == &f && fits(a,n));
    if (++f.stores == f.fail_at) return PILOT_STATUS_IO;
    memcpy(f.dst+(a-SLOT), value, n);
    if (f.damage) f.dst[a-SLOT] ^= 1;
    return PILOT_STATUS_OK;
}
static void begin(unsigned fail, unsigned read, unsigned damage) {
    f.fail_at=fail; f.fail_read=read; f.damage=damage; f.reads=f.stores=0;
    f.dst=visible();
    A9Backend config={.gates=A9_ALLOW_DATA,.context=&f,.read=load,.store=store};
    api=a9m3_offline_open(&config);
    assert(api);
}
/* Caller serializes the whole transaction. Stage a complete private image so a
 * failed store or a bad readback never changes the visible record. */
static PilotStatus update(uint32_t gen, const unsigned char *old, const unsigned char *next, size_t n) {
    if (!old || !next || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    if (n>RECORD_BYTES) return PILOT_STATUS_RANGE;
    if (gen!=f.record.generation) return PILOT_STATUS_CONFLICT;
    if (gen==UINT32_MAX) return PILOT_STATUS_DISABLED;
    unsigned char expected[RECORD_BYTES];
    unsigned char *active=visible();
    memcpy(expected,active,sizeof expected);
    memcpy(expected,next,n);
    f.dst=f.record.bank[(gen+1u)&1u];
    memcpy(f.dst,active,RECORD_BYTES);
    PilotStatus rc=api->patch(SLOT,old,next,n);
    if (!rc && memcmp(f.dst,expected,RECORD_BYTES)) rc=PILOT_STATUS_IO;
    if (!rc && memcmp(active,expected,RECORD_BYTES)) {
        int result=publish_record(&f.record,gen,record_crc(expected));
        if (result!=COMMITTED) rc=PILOT_STATUS_IO;
    }
    f.dst=visible();
    return rc;
}
int main(void) {
    unsigned char zero[RECORD_BYTES]={0}, next[RECORD_BYTES]={1,0,2,0,3};
    begin(2,0,0);
    assert(api->patch(SLOT,zero,next,5)==PILOT_STATUS_IO);
    assert(f.stores==2 && visible()[0]==1 && visible()[2]==0 && visible()[4]==0);
    printf("baseline: second store failed, visible=%u,%u,%u,%u,%u\n",visible()[0],visible()[1],visible()[2],visible()[3],visible()[4]);
    a9m3_offline_close();
    memset(&f,0,sizeof f);
    for (unsigned i=1;i<=6;++i) {
        begin(i<=3?i:0, i==4?1:i==5?2:0, i==6);
        assert(update(0,zero,next,5)==PILOT_STATUS_IO);
        assert(!f.record.generation && !memcmp(visible(),zero,sizeof zero));
        assert(f.stores==(i<=3?i:i==4?0:3));
        unsigned stores=f.stores, reads=f.reads;
        assert(api->write(SLOT,next,1)==PILOT_STATUS_DISABLED);
        assert(stores==f.stores && reads==f.reads);
        a9m3_offline_close();
    }
    puts("staged: 3 store faults, 2 read faults, corrupt readback: visible unchanged, session disabled");
    begin(0,0,0);
    assert(update(0,next,zero,5)==PILOT_STATUS_CONFLICT && !f.stores);
    assert(update(0,zero,next,0)==PILOT_STATUS_INVALID_ARGUMENT);
    assert(update(0,zero,next,RECORD_BYTES+1)==PILOT_STATUS_RANGE);
    assert(!update(0,zero,next,5) && f.stores==3 && f.record.generation==1);
    assert(!memcmp(visible(),next,sizeof next));
    assert(update(0,zero,next,5)==PILOT_STATUS_CONFLICT);
    assert(!update(1,next,next,5) && f.stores==3 && f.record.generation==1);
    assert(!update(1,next,zero,5) && f.record.generation==2);
    assert(!memcmp(visible(),zero,sizeof zero));
    puts("staged: conflict, bounds, stale generation, no-op, restore OK");
    unsigned sizes[]={1,4,32,64,256,1024,2048,2049,4095,4096};
    for (unsigned i=0;i<sizeof sizes/sizeof *sizes;++i) {
        unsigned n=sizes[i], gen=f.record.generation;
        memset(next,0,sizeof next);
        for (unsigned k=0;k<n;k+=2) next[k]=(unsigned char)(k%251+1);
        next[n-1]=0x5a;
        assert(!update(gen,zero,next,n) && f.record.generation==gen+1);
        assert(!memcmp(visible(),next,sizeof next));
        assert(!update(gen+1,next,zero,n) && f.record.generation==gen+2);
        assert(!memcmp(visible(),zero,sizeof zero));
        printf("%u bytes roundtrip OK\n",n);
    }
    a9m3_offline_close();
    return 0;
}
