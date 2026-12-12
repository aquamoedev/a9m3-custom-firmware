/* Intentionally absent from the camera library and probes. */
#ifdef PILOT_A9M3_OFFLINE
#include "offline.h"
#include "pilot_queue.h"
#include "pilot_mod_util.h"

static PilotQueue jobs = PILOT_QUEUE_INIT;
static Mutex mutex = MUTEX_INIT;
static A9Backend backend;
static uint32_t sequence;
static int active;

static PilotStatus gate(uint64_t a, const void *value, size_t n)
{
    if (!value || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    int kind = a9m3_offline_class(a,n);
    if (!kind) return PILOT_STATUS_RANGE;
    unsigned required = kind == A9_CODE ? A9_ALLOW_CODE : A9_ALLOW_DATA;
    return active && (backend.gates & required) ? PILOT_STATUS_OK : PILOT_STATUS_DISABLED;
}

static PilotStatus read_bytes(uint64_t a, void *out, size_t n)
{
    if (!out || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    if (!a9m3_span_allowed(a,n)) return PILOT_STATUS_RANGE;
    lock(&mutex);
    PilotStatus rc = active ? backend.read(backend.context,(uint32_t)a,out,n) : PILOT_STATUS_DISABLED;
    if (rc == PILOT_STATUS_IO) active = 0;
    unlock(&mutex);
    return rc;
}

static PilotStatus send_frame(uint32_t addr, const uint8_t *next, size_t n)
{
    uint8_t frame[A9_PREFIX+A9_INLINE] = {0x7e,4};
    if (!++sequence) ++sequence;
    pm_wr_u32(frame,4,sequence);
    pm_wr_u32(frame,8,addr);
    pm_wr_u16(frame,12,(uint16_t)n);
    memcpy(frame+A9_PREFIX,next,n);
    A9Status ack = {0};
    PilotStatus rc = backend.exchange(backend.context,A9_MQ,frame,A9_PREFIX+n,&ack);
    if (rc || ack.magic != A9_PTCH || ack.seq != sequence || ack.result || ack.target != addr)
        return PILOT_STATUS_IO;
    return PILOT_STATUS_OK;
}

static PilotStatus transact(uint32_t addr, const void *old, const uint8_t *next, size_t n)
{
    uint8_t buf[PILOT_CP_MEM_TRANSFER_MAX];
    PilotStatus rc = backend.read(backend.context,addr,buf,n);
    if (rc) return rc;
    if (old && memcmp(old,buf,n)) return PILOT_STATUS_CONFLICT;
    if (!memcmp(buf,next,n)) return PILOT_STATUS_OK;
    if (a9m3_offline_class(addr,n) == A9_CODE) {
        for (size_t i=0; i<n; i+=A9_INLINE) {
            size_t k = n-i > A9_INLINE ? A9_INLINE : n-i;
            if (memcmp(buf+i,next+i,k) && send_frame(addr+i,next+i,k)) return PILOT_STATUS_IO;
        }
    } else {
        for (size_t i=0; i<n;) {
            if (buf[i] == next[i]) { ++i; continue; }
            size_t start = i;
            while (i<n && buf[i] != next[i]) ++i;
            if (backend.store(backend.context,addr+start,next+start,i-start)) return PILOT_STATUS_IO;
        }
    }
    if (backend.read(backend.context,addr,buf,n) || memcmp(buf,next,n)) return PILOT_STATUS_IO;
    return PILOT_STATUS_OK;
}

static PilotStatus apply(uint64_t a, const void *old, const void *value, size_t n)
{
    lock(&mutex);
    PilotStatus rc = gate(a,value,n);
    if (!rc) rc = transact((uint32_t)a,old,value,n);
    if (rc == PILOT_STATUS_IO) active = 0; /* ambiguous completion: no retries */
    unlock(&mutex);
    return rc;
}
static PilotStatus write_bytes(uint64_t a, const void *value, size_t n)
{ return apply(a,NULL,value,n); }
static PilotStatus patch(uint64_t a, const void *old, const void *value, size_t n)
{ return old ? apply(a,old,value,n) : PILOT_STATUS_INVALID_ARGUMENT; }

static PilotStatus submit(uint64_t a, const void *old, const void *value, size_t n,
                          PilotCpMemCallback cb, void *user)
{
    lock(&mutex);
    PilotStatus rc = gate(a,value,n);
    if (!rc) rc = pilot_enqueue(&jobs,a,old,value,n,cb,user);
    unlock(&mutex);
    return rc;
}
static PilotStatus write_async(uint64_t a, const void *value, size_t n, PilotCpMemCallback cb, void *user)
{ return submit(a,NULL,value,n,cb,user); }
static PilotStatus patch_async(uint64_t a, const void *old, const void *value, size_t n,
                               PilotCpMemCallback cb, void *user)
{ return old ? submit(a,old,value,n,cb,user) : PILOT_STATUS_INVALID_ARGUMENT; }

const PilotCpMemApi *a9m3_offline_open(const A9Backend *config)
{
    static const PilotCpMemApi table = {
        .struct_size=sizeof table, .read=read_bytes, .write=write_bytes, .patch=patch,
        .write_async=write_async, .patch_async=patch_async
    };
    if (backend.read || !config || !config->read || (config->gates & ~(A9_ALLOW_DATA|A9_ALLOW_CODE)) ||
        ((config->gates & A9_ALLOW_DATA) && !config->store) ||
        ((config->gates & A9_ALLOW_CODE) && !config->exchange)) return NULL;
    if (config->gates && !pilot_queue_start(&jobs,apply)) return NULL;
    backend = *config;
    sequence = 0;
    active = 1;
    return &table;
}
void a9m3_offline_close(void)
{
    if (backend.gates) pilot_queue_drain(&jobs);
    active = 0;
    backend = (A9Backend){0};
}

#ifndef _WIN32
#include <dlfcn.h>
void a9m3_mock_unload(A9Osal *o)
{
    if (o->handle) dlclose(o->handle);
    *o = (A9Osal){0};
}
int a9m3_mock_resolve(A9Osal *o)
{
    if (!o || o->handle) return 0;
    void *h = dlopen("./libosal_uipc.so",RTLD_NOW|RTLD_LOCAL);
    if (!h) return 0;
    o->handle = h;
    o->alloc = dlsym(h,"osal_valloc_msg_wait");
    o->source = dlsym(h,"osal_set_msg_src");
    o->send = dlsym(h,"osal_snd_msg");
    o->release = dlsym(h,"osal_free_msg");
    if (o->alloc && o->source && o->send && o->release && dlsym(h,"pilot_mock_arena")) return 1;
    a9m3_mock_unload(o);
    return 0;
}
#endif
#endif
