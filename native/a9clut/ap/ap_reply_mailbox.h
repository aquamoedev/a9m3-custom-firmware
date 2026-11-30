/* One worker request, one receiver. No stack pointer escapes the worker.
 * A receiver preempted during delivery cannot delay expiry on the worker. */
#ifndef A9CLUT_AP_REPLY_MAILBOX_H
#define A9CLUT_AP_REPLY_MAILBOX_H
#include "a9clut_proto.h"
enum { MB_EMPTY, MB_SETUP, MB_WAIT, MB_COPY, MB_READY, MB_ABANDONED };
typedef struct {
    uint32_t state, seq;
    uint8_t op;
    a9clut_rpc_reply reply;
    uint64_t received_ms; /* published with the matching frame, before MB_READY */
} a9clut_mailbox;

static inline int mb_move(a9clut_mailbox *m, uint32_t from, uint32_t to) {
    return __atomic_compare_exchange_n(&m->state,&from,to,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
}
static inline int mb_begin(a9clut_mailbox *m, uint32_t seq, uint8_t op) {
    if (!seq || !mb_move(m,MB_EMPTY,MB_SETUP)) return 0;
    m->seq=seq; m->op=op;
    __atomic_store_n(&m->state,MB_WAIT,__ATOMIC_RELEASE);
    return 1;
}
/* Input length is the received payload size, never the sender's requested
 * capacity. Consume our stale/duplicate replies, leave other traffic alone. */
static inline int mb_deliver(a9clut_mailbox *m,const void *data,size_t length,uint64_t received_ms) {
    const a9clut_rpc_reply *p=(const a9clut_rpc_reply *)data;
    if (!p || length!=sizeof(*p) || p->msg_type!=1 ||
        p->api_id!=A9CLUT_IPC_API_ID || p->magic!=A9CLUT_RPC_MAGIC) return 0;
    if (!mb_move(m,MB_WAIT,MB_COPY)) return 1;
    int match=p->seq==m->seq && p->op==m->op;
    if (match) { m->reply=*p; m->received_ms=received_ms; }
    if (!mb_move(m,MB_COPY,match ? MB_READY : MB_WAIT))
        __atomic_store_n(&m->state,MB_EMPTY,__ATOMIC_RELEASE); /* worker expired */
    return 1;
}
/* Only the worker which won mb_begin calls take/expire. */
static inline int mb_take(a9clut_mailbox *m,a9clut_rpc_reply *out,uint64_t *received_ms) {
    if (__atomic_load_n(&m->state,__ATOMIC_ACQUIRE)!=MB_READY) return 0;
    *out=m->reply;
    if (received_ms) *received_ms=m->received_ms;
    __atomic_store_n(&m->state,MB_EMPTY,__ATOMIC_RELEASE);
    return 1;
}
static inline void mb_expire(a9clut_mailbox *m) {
    for (;;) {
        uint32_t s=__atomic_load_n(&m->state,__ATOMIC_ACQUIRE);
        if (s!=MB_WAIT && s!=MB_READY && s!=MB_COPY) return;
        if (mb_move(m,s,s==MB_COPY ? MB_ABANDONED : MB_EMPTY)) return;
    }
}
#endif
