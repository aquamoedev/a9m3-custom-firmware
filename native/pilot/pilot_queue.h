#ifndef PILOT_QUEUE_H
#define PILOT_QUEUE_H
#include "pilot_internal.h"
#include <stdlib.h>
#include <string.h>

/* Single owner, one FIFO per backend. Stop submissions before draining.
 * Neither the transaction nor the completion callback runs under the queue lock. */
typedef struct PilotJob {
    struct PilotJob *next;
    uint64_t a;
    size_t n;
    int has_old;
    PilotCpMemCallback cb;
    void *user;
    uint8_t bytes[];
} PilotJob;
typedef struct {
    Mutex mutex;
    Cond changed;
    PilotJob *head, *tail;
    unsigned depth;
    int accepting;
    PilotStatus (*apply)(uint64_t, const void *, const void *, size_t);
#ifdef _WIN32
    HANDLE worker;
#else
    pthread_t worker;
#endif
} PilotQueue;
#define PILOT_QUEUE_INIT { .mutex=MUTEX_INIT, .changed=COND_INIT }

#ifdef _WIN32
static DWORD WINAPI pilot_queue_run(void *arg)
#else
static void *pilot_queue_run(void *arg)
#endif
{
    PilotQueue *q = arg;
    for (;;) {
        lock(&q->mutex);
        while (!q->head && q->accepting) wait_cond(&q->changed,&q->mutex);
        PilotJob *j = q->head;
        if (!j) { unlock(&q->mutex); break; }
        q->head = j->next;
        if (!q->head) q->tail = NULL;
        --q->depth;
        unlock(&q->mutex);
        PilotStatus rc = q->apply(j->a,j->has_old ? j->bytes+j->n : NULL,j->bytes,j->n);
        if (j->cb) j->cb(rc,j->user);
        free(j);
    }
    return 0;
}

static int pilot_queue_start(PilotQueue *q, PilotStatus (*apply)(uint64_t,const void *,const void *,size_t))
{
    q->apply = apply;
    q->accepting = 1;
#ifdef _WIN32
    q->worker = CreateThread(NULL,0,pilot_queue_run,q,0,NULL);
    if (!q->worker) q->accepting = 0;
#else
    if (pthread_create(&q->worker,NULL,pilot_queue_run,q)) q->accepting = 0;
#endif
    return q->accepting;
}

static void pilot_queue_drain(PilotQueue *q)
{
    lock(&q->mutex);
    q->accepting = 0;
    wake(&q->changed);
    unlock(&q->mutex);
#ifdef _WIN32
    WaitForSingleObject(q->worker,INFINITE);
    CloseHandle(q->worker);
#else
    pthread_join(q->worker,NULL);
#endif
}

static PilotStatus pilot_enqueue(PilotQueue *q, uint64_t a, const void *old, const void *next,
                                 size_t n, PilotCpMemCallback cb, void *user)
{
    if (!next || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    if (n > PILOT_CP_MEM_TRANSFER_MAX) return PILOT_STATUS_RANGE;
    lock(&q->mutex);
    if (!q->accepting) { unlock(&q->mutex); return PILOT_STATUS_DISABLED; }
    if (q->depth>=16) { unlock(&q->mutex); return PILOT_STATUS_SYSTEM; }
    PilotJob *j = malloc(sizeof(*j)+n*(old ? 2 : 1));
    if (!j) { unlock(&q->mutex); return PILOT_STATUS_SYSTEM; }
    j->next=NULL; j->a=a; j->n=n; j->has_old=old!=NULL; j->cb=cb; j->user=user;
    memcpy(j->bytes,next,n);
    if (old) memcpy(j->bytes+n,old,n);
    if (q->tail) q->tail->next=j; else q->head=j;
    q->tail=j;
    ++q->depth;
    wake(&q->changed);
    unlock(&q->mutex);
    return PILOT_STATUS_OK;
}
#endif
