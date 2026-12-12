#include "pilot_internal.h"
#include "pilot_frame.h"
#include "pilot_mod_util.h"
#include <stdlib.h>
#include <string.h>

static PilotStore store;
static Mutex mem = MUTEX_INIT, queue = MUTEX_INIT;
static Cond changed = COND_INIT;
static int active, stopping;
static uint32_t seq;
#ifdef PILOT_TESTING
static unsigned frames, writes;
static int fail_verify;
void pilot_cp_test_stats(unsigned *f, unsigned *w, int fault)
{
    lock(&mem); *f=frames; *w=writes; fail_verify=fault; unlock(&mem);
}
#endif
static PilotStatus cp_read(uint64_t a, void *out, size_t n)
{
    if (!out || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    int code; lock(&mem);
    uint8_t *p=pilot_store_range(&store,a,n,&code);
    PilotStatus rc = !active ? PILOT_STATUS_DISABLED : !p ? PILOT_STATUS_RANGE : PILOT_STATUS_OK;
    if (rc==PILOT_STATUS_OK) memcpy(out,p,n);
    unlock(&mem); return rc;
}
static PilotStatus transact(uint64_t a,const void *old,const uint8_t *next,size_t n)
{
    int code;
    uint8_t *p=pilot_store_range(&store,a,n,&code);
    if (!active) return PILOT_STATUS_DISABLED;
    if (!p) return PILOT_STATUS_RANGE;
    if (old && memcmp(p,old,n)) return PILOT_STATUS_CONFLICT;
    if (!memcmp(p,next,n)) return PILOT_STATUS_OK;
    if (code) {
        uint8_t frame[PILOT_FRAME_PREFIX+PILOT_INLINE_MAX]={0x7e,4};
        for (size_t i=0; i<n;) {
            size_t k=n-i > PILOT_INLINE_MAX ? PILOT_INLINE_MAX : n-i;
            if (memcmp(p+i,next+i,k)) {
                if (!++seq) ++seq;
                pm_wr_u32(frame,4,seq); pm_wr_u32(frame,8,(uint32_t)(a+i)); pm_wr_u16(frame,12,(uint16_t)k);
                memcpy(frame+PILOT_FRAME_PREFIX,next+i,k);
                PilotStatus rc=pilot_frame_apply(&store,frame,PILOT_FRAME_PREFIX+k);
                if (rc!=PILOT_STATUS_OK) return rc;
#ifdef PILOT_TESTING
                ++frames;
#endif
            }
            i+=k;
        }
    } else memcpy(p,next,n);
#ifdef PILOT_TESTING
    ++writes;
    if (fail_verify) { fail_verify=0; p[0]^=1; }
#endif
    uint8_t verify[PILOT_CP_MEM_TRANSFER_MAX];
    memcpy(verify,p,n);
    return memcmp(verify,next,n) ? PILOT_STATUS_IO : PILOT_STATUS_OK;
}
static PilotStatus patch(uint64_t a,const void *old,const void *next,size_t n)
{
    if (!next || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    lock(&mem); PilotStatus rc=transact(a,old,next,n); unlock(&mem); return rc;
}
static PilotStatus cp_write(uint64_t a,const void *next,size_t n) { return patch(a,NULL,next,n); }

typedef struct Job {
    struct Job *next; uint64_t a; size_t n; int has_old;
    PilotCpMemCallback cb; void *user; uint8_t bytes[];
} Job;
static Job *head,*tail;
static unsigned depth;
#ifdef _WIN32
static HANDLE worker;
static DWORD WINAPI run(void *unused)
#else
static pthread_t worker;
static void *run(void *unused)
#endif
{
    (void)unused;
    for (;;) {
        lock(&queue);
        while (!head && !stopping) wait_cond(&changed,&queue);
        Job *j=head;
        if (!j) { unlock(&queue); break; }
        head=j->next; if (!head) tail=NULL; --depth; unlock(&queue);
        PilotStatus rc=patch(j->a,j->has_old ? j->bytes+j->n : NULL,j->bytes,j->n);
        if (j->cb) j->cb(rc,j->user);
        free(j);
    }
    return 0;
}
static PilotStatus submit(uint64_t a,const void *old,const void *next,size_t n,PilotCpMemCallback cb,void *user)
{
    if (!next || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    int code;
    if (!pilot_store_range(&store,a,n,&code)) return PILOT_STATUS_RANGE;
    lock(&queue);
    if (!active || stopping) { unlock(&queue); return PILOT_STATUS_DISABLED; }
    if (depth>=16) { unlock(&queue); return PILOT_STATUS_SYSTEM; }
    Job *j=malloc(sizeof(*j)+n*(old ? 2 : 1));
    if (!j) { unlock(&queue); return PILOT_STATUS_SYSTEM; }
    j->next=NULL; j->a=a; j->n=n; j->has_old=old!=NULL; j->cb=cb; j->user=user;
    memcpy(j->bytes,next,n); if (old) memcpy(j->bytes+n,old,n);
    if (tail) tail->next=j; else head=j;
    tail=j; ++depth; wake(&changed); unlock(&queue); return PILOT_STATUS_OK;
}
static PilotStatus write_async(uint64_t a,const void *next,size_t n,PilotCpMemCallback cb,void *u)
{ return submit(a,NULL,next,n,cb,u); }
const PilotCpMemApi pilot_cp_table={.struct_size=sizeof(PilotCpMemApi),.read=cp_read,.write=cp_write,
    .patch=patch,.write_async=write_async,.patch_async=submit};
int pilot_cp_open(void)
{
    memset(&store,0,sizeof(store)); seq=0; stopping=0;
#ifdef PILOT_TESTING
    writes=frames=0; fail_verify=0;
#endif
#ifdef _WIN32
    worker=CreateThread(NULL,0,run,NULL,0,NULL);
    if (!worker) return 0;
#else
    if (pthread_create(&worker,NULL,run,NULL)) return 0;
#endif
    active=1; return 1;
}
void pilot_cp_close(void)
{
    lock(&queue); stopping=1; wake(&changed); unlock(&queue);
#ifdef _WIN32
    WaitForSingleObject(worker,INFINITE); CloseHandle(worker);
#else
    pthread_join(worker,NULL);
#endif
    active=0;
}
