#include "photo_delivery.h"
#include "cache_common.h"

static int exact(const a9photo_lane *s,uint32_t e,uint32_t i) {
    return s && i && e && s->held.id.epoch==e && s->held.id.serial==i;
}
static int next(const a9photo_lane *s,uint32_t e,uint32_t i) {
    return s && e && i && s->held.id.epoch==e && s->held.id.serial!=UINT32_MAX &&
        i==s->held.id.serial+1u && (s->state==PHOTO_IDLE || s->state==PHOTO_DONE ||
                                     s->state==PHOTO_CANCELED);
}
static uint32_t delivery_crc(const a9photo_delivery *d) {
    return ~cache_crc_update(~0u,d,offsetof(a9photo_delivery,crc));
}
int a9photo_lane_init(a9photo_lane *s,uint32_t epoch) {
    /* A zero-initialized NEW lane only. Never reset an ambiguous execution
     * on a live connection. The owner supplies freshness across reboots. */
    if (!s || !epoch || s->held.id.epoch) return 0;
    s->held.id=(a9photo_id){epoch,0};
    s->state=PHOTO_IDLE;
    return 1;
}
void a9photo_lane_retire(a9photo_lane *s) {
    if (!s || !s->held.id.epoch) return;
    switch (s->state) {
    case PHOTO_RUNNING: s->state=PHOTO_DRAIN_RUNNING; break;
    case PHOTO_FALLBACK: s->state=PHOTO_DRAIN_FALLBACK; break;
    case PHOTO_DRAIN_RUNNING: case PHOTO_DRAIN_FALLBACK: break;
    default: s->state=PHOTO_RETIRED; break;
    }
}
int a9photo_lane_reopen(a9photo_lane *s,uint32_t epoch) {
    if (!s || s->state!=PHOTO_RETIRED || epoch<=s->held.id.epoch) return 0;
    s->held.id=(a9photo_id){epoch,0};
    s->parts=0;
    s->state=PHOTO_IDLE;
    return 1;
}
static const uint16_t scalar[8]={0x1d4,0x1e0,0x1ec,0x6e4,0x6f0,0x6fc,0x708,0x714};
const a9photo_delivery *a9photo_tx_stage(a9photo_lane *s,const a9photo_settings_job *j,
                                         const uint8_t *native,size_t size) {
    if (!s || !j || !native || size!=A9PHOTO_BATCH_BYTES || !s->held.id.epoch ||
        s->state!=PHOTO_IDLE || s->held.id.serial==UINT32_MAX ||
        j->format!=A9PHOTO_JOB_V1 || j->reserved ||
        j->crc32!=~cache_crc_update(~0u,j,offsetof(a9photo_settings_job,crc32))) return NULL;
    /* Only these eight bytes can differ. Retain their originals instead of
     * borrowing the native formatter's buffer past its synchronous return. */
    unsigned from=0;
    for (unsigned k=0;k<8;k++) {
        unsigned at=scalar[k];
        if (!cache_equal(native+from,j->batch+from,at-from) ||
            (!j->generation && native[at]!=j->batch[at])) return NULL;
        from=at+1;
    }
    if (!cache_equal(native+from,j->batch+from,size-from)) return NULL;
    for (unsigned k=0;k<8;k++) s->original[k]=native[scalar[k]];
    s->held.id.serial++;
    cache_copy(&s->held.job,j,sizeof(*j));
    s->held.reserved=0;
    s->held.crc=delivery_crc(&s->held);
    s->state=PHOTO_PENDING;
    return &s->held;
}
static uint32_t part_len(uint32_t i) {
    if (i>=A9PHOTO_PARTS) return 0;
    return i+1u==A9PHOTO_PARTS ? sizeof(a9photo_settings_job)-i*A9PHOTO_PART_BYTES : A9PHOTO_PART_BYTES;
}
static uint32_t piece_crc(const a9photo_piece *p,uint32_t n) {
    return cache_crc_pair(p,offsetof(a9photo_piece,crc),p->payload,n);
}
size_t a9photo_tx_piece(const a9photo_lane *s,uint32_t i,a9photo_piece *p) {
    uint32_t n=part_len(i);
    if (!s || s->state!=PHOTO_PENDING || !p || !n) return 0;
    p->id=s->held.id; p->index=i; p->delivery_crc=s->held.crc;
    cache_copy(p->payload,(const uint8_t *)&s->held.job+i*A9PHOTO_PART_BYTES,n);
    p->crc=piece_crc(p,n);
    return offsetof(a9photo_piece,payload)+n;
}
int a9photo_rx_piece(a9photo_lane *s,const a9photo_piece *p,size_t size) {
    if (!s || s->state>=PHOTO_RETIRED || !p || ((uintptr_t)p&3u) || size<offsetof(a9photo_piece,payload)) return 0;
    uint32_t n=part_len(p->index);
    if (!n || size!=offsetof(a9photo_piece,payload)+n || p->crc!=piece_crc(p,n)) return 0;
    if (!exact(s,p->id.epoch,p->id.serial)) {
        if (!next(s,p->id.epoch,p->id.serial)) return 0;
        s->held.id=p->id;
        s->held.crc=p->delivery_crc;
        s->held.reserved=0;
        s->parts=0;
        s->state=PHOTO_COLLECTING;
    }
    if (s->state==PHOTO_CANCELED) return 1;
    if (s->held.crc!=p->delivery_crc) return 0;
    uint8_t *dst=(uint8_t *)&s->held.job+p->index*A9PHOTO_PART_BYTES;
    uint32_t bit=1u<<p->index;
    if (s->state!=PHOTO_COLLECTING || (s->parts&bit))
        return cache_equal(dst,p->payload,n);
    cache_copy(dst,p->payload,n);
    s->parts|=bit;
    if (s->parts==(1u<<A9PHOTO_PARTS)-1u) {
        if (delivery_crc(&s->held)!=s->held.crc) {
            /* No execution was possible. Fence the bad serial; do not let
             * delayed fragments resurrect a withdrawn job. */
            s->state=PHOTO_CANCELED;
            return 0;
        }
        s->state=PHOTO_READY;
    }
    return 1;
}
const a9photo_settings_job *a9photo_rx_start(a9photo_lane *s,uint32_t e,uint32_t i) {
    if (!exact(s,e,i) || s->state!=PHOTO_READY) return NULL;
    s->state=PHOTO_RUNNING;
    return &s->held.job;
}
int a9photo_rx_cancel(a9photo_lane *s,uint32_t e,uint32_t i) {
    if (!s || s->state>=PHOTO_RETIRED) return 0;
    if (!exact(s,e,i)) {
        if (!next(s,e,i)) return 0;
        s->held.id.serial=i;
        s->state=PHOTO_CANCELED;
    } else if (s->state==PHOTO_READY || s->state==PHOTO_COLLECTING) s->state=PHOTO_CANCELED;
    /* RUNNING, DONE and UNKNOWN never become a license for fallback. */
    return 1;
}
int a9photo_rx_finish(a9photo_lane *s,uint32_t e,uint32_t i,int success) {
    if (!exact(s,e,i)) return 0;
    if (s->state==PHOTO_DRAIN_RUNNING) { s->state=PHOTO_RETIRED; return 1; }
    if (s->state!=PHOTO_RUNNING) return 0;
    s->state=success ? PHOTO_DONE : PHOTO_UNKNOWN;
    return 1;
}
int a9photo_rx_receipt(const a9photo_lane *s,a9photo_receipt *out) {
    if (!s || !out || !s->held.id.serial ||
        ((s->state<PHOTO_READY || s->state>PHOTO_UNKNOWN) && s->state!=PHOTO_COLLECTING)) return 0;
    out->id=s->held.id;
    out->state=s->state;
    out->crc=~cache_crc_update(~0u,out,offsetof(a9photo_receipt,crc));
    return 1;
}
int a9photo_tx_receipt(a9photo_lane *s,const a9photo_receipt *r,uint8_t *fallback,size_t capacity) {
    /* The caller only supplies intact replies from its paired receiver. */
    if (!r || r->crc!=~cache_crc_update(~0u,r,offsetof(a9photo_receipt,crc)) ||
        !exact(s,r->id.epoch,r->id.serial) || s->state!=PHOTO_PENDING) return PHOTO_NO_ACTION;
    switch (r->state) {
    case PHOTO_CANCELED:
        if (!fallback || capacity<A9PHOTO_BATCH_BYTES) return PHOTO_NO_ACTION;
        s->state=PHOTO_FALLBACK;
        cache_copy(fallback,s->held.job.batch,A9PHOTO_BATCH_BYTES);
        for (unsigned k=0;k<8;k++) fallback[scalar[k]]=s->original[k];
        return PHOTO_RUN_FALLBACK;
    case PHOTO_DONE: s->state=PHOTO_IDLE; return PHOTO_COMPLETE;
    case PHOTO_UNKNOWN: s->state=PHOTO_UNKNOWN; return PHOTO_STOP;
    default: return PHOTO_NO_ACTION;
    }
}
int a9photo_tx_finish_fallback(a9photo_lane *s,uint32_t e,uint32_t i,int success) {
    if (!exact(s,e,i)) return 0;
    if (s->state==PHOTO_DRAIN_FALLBACK) { s->state=PHOTO_RETIRED; return 1; }
    if (s->state!=PHOTO_FALLBACK) return 0;
    s->state=success ? PHOTO_IDLE : PHOTO_UNKNOWN;
    return 1;
}
