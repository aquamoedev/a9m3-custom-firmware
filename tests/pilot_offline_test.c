#include "a9m3/offline.h"
#include "pilot_internal.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <dlfcn.h>
static A9Osal osal;
#endif

enum { CODE=0x700000, DATA=0x1400000 };
static uint8_t code[4096], data[4096];
static unsigned reads, stores, frames, bad_ack, corrupt;
static FILE *record;
static A9Status status;
static A9Arena arena = {code,CODE,sizeof code,&status};

static PilotStatus load(void *p, uint32_t a, void *out, size_t n)
{
    assert(p==&arena && (a==CODE || a==DATA) && n<=sizeof code);
    ++reads;
    memcpy(out,a==CODE ? code : data,n);
    return 0;
}
static PilotStatus store(void *p, uint32_t a, const void *value, size_t n)
{
    assert(p==&arena && a>=DATA && a+n<=DATA+sizeof data);
    for (size_t i=0; i<n; ++i) assert(data[a-DATA+i]!=((const uint8_t *)value)[i]);
    ++stores;
    memcpy(data+(a-DATA),value,n);
    if (corrupt) data[a-DATA]^=1;
    return 0;
}
static PilotStatus exchange(void *p, uint32_t mq, const uint8_t *frame, size_t n, A9Status *ack)
{
    assert(p==&arena && mq==A9_MQ && n<=A9_PREFIX+A9_INLINE);
    if (record) assert(fwrite(frame,1,n,record)==n);
    ++frames;
#ifdef _WIN32
    assert(a9m3_uipc_v4(&arena,mq,frame,(uint32_t)n)==0);
#else
    void *msg = NULL;
    assert(!osal.alloc(mq,&msg,n,0));
    osal.source(msg,1);
    memcpy(msg,frame,n);
    if (osal.send(mq,msg)) { assert(!osal.release(mq,msg)); return PILOT_STATUS_IO; }
#endif
    *ack=status;
    if (bad_ack) ack->seq++;
    return 0;
}

static Mutex mutex = MUTEX_INIT;
static Cond changed = COND_INIT;
static int started, resume, done;
#ifdef _WIN32
static DWORD owner;
#else
static pthread_t owner;
#endif
static void complete(PilotStatus rc, void *arg)
{
#ifdef _WIN32
    assert(GetCurrentThreadId()!=owner);
#else
    assert(!pthread_equal(owner,pthread_self()));
#endif
    lock(&mutex);
    assert(rc==*(PilotStatus *)arg);
    started=1;
    wake(&changed);
    while (!resume) wait_cond(&changed,&mutex);
    ++done;
    unlock(&mutex);
}
int main(int argc, char **argv)
{
#ifdef _WIN32
    owner=GetCurrentThreadId();
#else
    owner=pthread_self();
    if (argc==1) {
        assert(!a9m3_mock_resolve(&osal) && !osal.handle && !osal.alloc && !osal.send);
        return 0;
    }
    assert(a9m3_mock_resolve(&osal));
    A9Arena *remote=dlsym(osal.handle,"pilot_mock_arena");
    assert(remote);
    *remote=arena;
    void *msg=NULL;
    assert(!osal.alloc(A9_MQ,&msg,16,0));
    osal.source(msg,1);
    assert(osal.send(0,msg) && !osal.release(A9_MQ,msg));
#endif
    assert(argc==2);
    uint8_t next[4096]={0}, old[4096]={0};
    A9Backend config={0,&arena,load,store,exchange};
    const PilotCpMemApi *cp=a9m3_offline_open(&config);
    assert(cp && !a9m3_offline_open(&config));
    assert(cp->write(DATA,next,1)==PILOT_STATUS_DISABLED);
    assert(cp->patch_async(CODE,old,next,1,complete,NULL)==PILOT_STATUS_DISABLED);
    assert(cp->write(A9_SIM_HANDLER,next,1)==PILOT_STATUS_RANGE && !reads);
    a9m3_offline_close();
    config.gates=A9_ALLOW_DATA;
    assert(a9m3_offline_open(&config)==cp);
    assert(cp->write(CODE,next,1)==PILOT_STATUS_DISABLED && !reads);
    next[0]=1; next[1]=2; next[3]=3;
    assert(!cp->patch(DATA,old,next,4) && reads==2 && stores==2);
    assert(!cp->write(DATA,next,4) && stores==2);
    assert(cp->patch(DATA,old,next,4)==PILOT_STATUS_CONFLICT);
    corrupt=1;
    assert(cp->write(DATA,old,4)==PILOT_STATUS_IO);
    assert(cp->read(DATA,old,1)==PILOT_STATUS_DISABLED);
    a9m3_offline_close();
    corrupt=0;
    config.gates=A9_ALLOW_CODE;
    config.exchange=NULL;
    assert(!a9m3_offline_open(&config));
    config.exchange=exchange;
    assert(a9m3_offline_open(&config));
    assert(cp->write(DATA,next,1)==PILOT_STATUS_DISABLED);
    assert(cp->write(0x244fff,next,2)==PILOT_STATUS_RANGE);
    assert(cp->write(0xccc000,next,2)==PILOT_STATUS_RANGE);
    assert(cp->write(CODE,next,4097)==PILOT_STATUS_RANGE);
    assert(cp->patch_async(CODE,NULL,next,2,NULL,NULL)==PILOT_STATUS_INVALID_ARGUMENT);
    record=fopen(argv[1],"wb");
    assert(record);
    memset(next,0x55,2048); memset(next+2048,0xaa,2048);
    assert(!cp->patch(CODE,old,next,4096) && frames==2 && status.seq==2);
    assert(!fclose(record)); record=NULL;
    assert(!cp->write(CODE,next,4096) && frames==2);
    next[2048]=1;
    assert(!cp->write(CODE,next,2049) && frames==3 && status.target==CODE+2048);
    PilotStatus ok=0, conflict=PILOT_STATUS_CONFLICT;
    assert(!cp->write_async(CODE,next,1,complete,&ok));
    lock(&mutex);
    while (!started) wait_cond(&changed,&mutex);
    memcpy(old,next,4); next[1]=0x66;
    assert(!cp->patch_async(CODE,old,next,4,complete,&ok));
    assert(!cp->patch_async(CODE,old,next,4,complete,&conflict));
    memset(old,0,4); memset(next,0,4);
    resume=1; wake(&changed); unlock(&mutex);
    a9m3_offline_close();
    assert(done==3 && code[1]==0x66 && frames==4);
    assert(cp->write(CODE,next,1)==PILOT_STATUS_DISABLED);
    assert(a9m3_offline_open(&config));
    bad_ack=1;
    assert(cp->write(CODE,next,1)==PILOT_STATUS_IO);
    assert(cp->write(CODE,next,1)==PILOT_STATUS_DISABLED && frames==5);
    a9m3_offline_close();
#ifndef _WIN32
    a9m3_mock_unload(&osal);
#endif
    puts("offline gates, diff, readback, frames, async and drain OK");
    return 0;
}
