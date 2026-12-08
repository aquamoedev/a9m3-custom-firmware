/* Track the ordinary AP model branch, before the live style encoder aliases
 * custom slots to their base style. A native send returning does not prove
 * delivery or that an EVF frame used these settings. */
#if !defined(A9CLUT_LIBRARY_ONLY) && !defined(A9CLUT_NATIVE_SCALARS)
#include <stdint.h>
#include <stddef.h>
#include "ap_clut.h"
#include "photo_look_packet.h"
#include "live_style_tag.h"

typedef struct { uint32_t seq,slot,base; } live_words;
static struct {
    uint64_t construction, dispatch_at_begin;
    uintptr_t object;
    live_words sampled;
    unsigned ordinary;
    uint64_t sent_construction, sent_dispatch;
} tracked;
static uint64_t constructions, dispatches;
static unsigned lock, inflight;
static int acquire(void) {
    unsigned zero=0;
    return __atomic_compare_exchange_n(&lock,&zero,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED);
}
static void release(void) { __atomic_store_n(&lock,0,__ATOMIC_RELEASE); }
static uint64_t serial(const uint64_t *p) { return __atomic_load_n(p,__ATOMIC_ACQUIRE); }
static uint64_t advance(uint64_t *p) { return __atomic_add_fetch(p,1,__ATOMIC_ACQ_REL); }
static const uint32_t *fields(const void *obj) {
    return (const uint32_t *)((const unsigned char *)obj+0x14);
}
static int same(const live_words *s,const uint32_t *p) {
    return s->seq==p[0] && s->slot==p[1] && s->base==p[2];
}

void a9clut_live_invalidate(void) { (void)advance(&constructions); }

/* Every construction enters this point before either model branch. Do not
 * read slot or base until the ordinary branch has actually stored them. */
void a9clut_live_begin(const void *obj) {
    uint64_t start=serial(&dispatches);
    uint64_t g=advance(&constructions);
    if (!obj || !acquire()) return;
    if (g==serial(&constructions)) {
        tracked.construction=g;
        tracked.dispatch_at_begin=start;
        tracked.object=(uintptr_t)obj;
        tracked.sampled.seq=fields(obj)[0];
        tracked.ordinary=0;
        tracked.sent_construction=0;
    }
    release();
}

void a9clut_live_ordinary(const void *obj) {
    if (!obj || !acquire()) return;
    const uint32_t *p=fields(obj);
    if (tracked.construction==serial(&constructions) && tracked.object==(uintptr_t)obj &&
        tracked.sampled.seq==p[0]) {
        tracked.sampled.slot=p[1];
        tracked.sampled.base=p[2];
        tracked.ordinary=1;
    }
    release();
}

/* Private to one native nine-message dispatch. Assembly reserves 64 bytes
 * immediately above the stock frame; no pointer to this scope escapes. */
struct live_preview {
    uintptr_t object;
    uint64_t construction, dispatch;
    uint32_t seq, session;
    uint32_t contrast_mode, contrast_index;
    uint8_t flags, first;
    uint8_t raw[8], value[8];
};
_Static_assert(sizeof(struct live_preview) <= 64, "live dispatch stack scope");
static uint64_t preview_dispatches;

static uint32_t preview_session(void) {
    return __atomic_load_n(&a9clut_ap_get_state()->cp_session,__ATOMIC_ACQUIRE);
}

void a9clut_live_preview_begin(struct live_preview *p, const uint32_t *obj) {
    static const int8_t lo[8] = {-9,-9,-9,0,-9,0,1,0};
    static const int8_t hi[8] = { 9, 9, 9,9, 9,9,5,9};
    p->object=0;
    const uint64_t d=advance(&preview_dispatches), g=serial(&constructions);
    if (!obj || ((uintptr_t)obj & 3u) || !g || !acquire()) return;
    const uint32_t *f=fields(obj);
    const int eligible=g==serial(&constructions) && tracked.construction==g &&
        tracked.object==(uintptr_t)obj && tracked.ordinary &&
        same(&tracked.sampled,f) && a9clut_source_is_direct_st(f[1],f[2]);
    const uint32_t seq=eligible ? tracked.sampled.seq : 0;
    release();
    if (!eligible) return;

    const uint32_t session=preview_session();
    int16_t values[8];
    if (!a9clut_ap_read_native_preview(values)) return;
    const uint8_t *raw=(const uint8_t *)obj+0x20;
    const unsigned flags=raw[8];
    const uint32_t mode=obj[0x2c/4], index=obj[0x30/4];
    /* 32544E0 puts obj+2c into req[2] and obj+30 into req[6].
     * 3332184 tests req[6]==1, THEN indexes req[2] (0..21).
     * The old reversed interpretation rejected valid mode/index values>1,
     * disabling ALL eight overrides, not just contrast. */
    const int table=(flags & 1u) && index==1u;
    if (flags>1u || (table && mode>21u)) return;
    p->first=0; /* private Contrast is authoritative even on table input */
    for (unsigned i=p->first;i<8u;++i) {
        const int original=lo[i]<0 ? (int)(int8_t)raw[i] : (int)raw[i];
        if (original<lo[i] || original>hi[i] ||
            values[i]<lo[i] || values[i]>hi[i]) return;
        p->raw[i]=raw[i];
        p->value[i]=(uint8_t)values[i];
    }
    if (g!=serial(&constructions) || d!=serial(&preview_dispatches) ||
        session!=preview_session()) return;
    p->seq=seq;
    p->session=session;
    p->construction=g;
    p->dispatch=d;
    p->flags=(uint8_t)flags;
    p->contrast_mode=mode;
    p->contrast_index=index;
    p->object=(uintptr_t)obj;
}

/* The native caller builds one request at SP+0x40 for each scalar and keeps
 * its result at SP+0x38. The trampoline restores the request byte after BL. */
int a9clut_live_preview_value(const struct live_preview *p, const uint32_t *obj,
                              const uint32_t *req, unsigned i) {
    if (!obj || p->object!=(uintptr_t)obj || i>=8u || i<p->first ||
        p->construction!=serial(&constructions) || p->dispatch!=serial(&preview_dispatches) ||
        p->session!=preview_session())
        return -1;
    const uint32_t *f=fields(obj);
    const uint8_t *raw=(const uint8_t *)obj+0x20;
    const uint8_t *input=(const uint8_t *)req;
    if (f[0]!=p->seq || !a9clut_source_is_direct_st(f[1],f[2]) ||
        req[0]!=p->seq || raw[i]!=p->raw[i] || input[4]!=p->raw[i] ||
        raw[8]!=p->flags || input[5]!=p->flags ||
        obj[0x2c/4]!=p->contrast_mode || req[2]!=p->contrast_mode ||
        obj[0x30/4]!=p->contrast_index || (!i && req[6]!=p->contrast_index))
        return -1;
    return p->value[i];
}

extern uintptr_t clut_orig_live_send(const uint32_t *,uint32_t *);
/* Only the matching stock call stack may mark its own outgoing style. The
 * same sender is used elsewhere for synthetic ST and for native custom slots. */
static struct {
    unsigned busy;
    uint32_t seq, session, serial;
    uint64_t construction, dispatch;
    uintptr_t entry_sp;
} tag_scope;
extern uintptr_t a9clut_tagged_native_call(const uint32_t *,uint32_t *,uintptr_t *);

void a9clut_tag_native_style(uint32_t queue,uint8_t *raw,size_t size,uint32_t api,
                             void *reply,size_t reply_size,uintptr_t outer_sp) {
    if (queue!=A9CLUT_IPC_MQ_ID || size!=12 || api || reply || reply_size ||
        !raw || !outer_sp || outer_sp!=__atomic_load_n(&tag_scope.entry_sp,__ATOMIC_ACQUIRE)) return;
    if (raw[0]!=5 || raw[2]!=0x2f || raw[3]!=0x40 || raw[8] || raw[9] || raw[10] || raw[11] ||
        ((uint32_t)raw[4] | (uint32_t)raw[5]<<8 | (uint32_t)raw[6]<<16 | (uint32_t)raw[7]<<24)!=tag_scope.seq ||
        tag_scope.construction!=serial(&constructions) || tag_scope.dispatch!=serial(&dispatches) ||
        __atomic_load_n(&inflight,__ATOMIC_ACQUIRE)!=1u ||
        tag_scope.session!=__atomic_load_n(&a9clut_ap_get_state()->cp_session,__ATOMIC_ACQUIRE)) return;
    live_tag_write(raw+9,tag_scope.serial);
}
uintptr_t a9clut_live_send(const uint32_t *req,uint32_t *status,const void *obj) {
    /* Any competing sender invalidates even if it cannot claim the lock.
     * An older completion must never reinstate a newer sender's provenance. */
    unsigned overlap=__atomic_fetch_add(&inflight,1,__ATOMIC_ACQ_REL);
    uint64_t d=advance(&dispatches), g=serial(&constructions);
    int matched=0;
    if (req && obj && status && acquire()) {
        matched=!overlap && g && tracked.construction==g && tracked.ordinary &&
            d-tracked.dispatch_at_begin==1u &&
            tracked.object==(uintptr_t)obj && same(&tracked.sampled,req) &&
            same(&tracked.sampled,fields(obj));
        if (d==serial(&dispatches)) {
            tracked.sent_construction=0;
            /* Even a vetoed or contended first dispatch consumes this
             * construction: dispatch_at_begin closes the try-lock miss. */
            if (tracked.object==(uintptr_t)obj && tracked.sampled.seq==req[0])
                tracked.ordinary=0;
        } else matched=0;
        release();
    }
    uintptr_t result;
    unsigned free=0;
    uint32_t serial_id, session;
    if (matched && a9clut_source_is_direct_st(req[1],req[2]) &&
        (serial_id=a9clut_ap_live_serial(&session)) &&
        __atomic_compare_exchange_n(&tag_scope.busy,&free,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)) {
        tag_scope.seq=req[0]; tag_scope.session=session;
        tag_scope.serial=serial_id;
        tag_scope.construction=g; tag_scope.dispatch=d;
        result=a9clut_tagged_native_call(req,status,&tag_scope.entry_sp);
        __atomic_store_n(&tag_scope.busy,0,__ATOMIC_RELEASE);
    } else result=clut_orig_live_send(req,status);
    if (matched && !*status && acquire()) {
        if (g==serial(&constructions) && d==serial(&dispatches) &&
            tracked.construction==g && same(&tracked.sampled,req) &&
            same(&tracked.sampled,fields(obj))) {
            tracked.sent_construction=g;
            tracked.sent_dispatch=d;
        }
        release();
    }
    __atomic_fetch_sub(&inflight,1,__ATOMIC_RELEASE);
    if(matched && !*status && a9clut_source_is_direct_st(req[1],req[2]))
        a9clut_schedule_saved_restore();
    return result;
}

/* A worker may copy a positive ordinary-model observation. Never supply an
 * implicit all-zero ST record on a miss. seq is not a capture or frame ID. */
__attribute__((retain)) int a9clut_ap_last_ordinary_live(uint32_t out[3]) {
    if (!out || !acquire()) return 0;
    int ok=!__atomic_load_n(&inflight,__ATOMIC_ACQUIRE) &&
        tracked.sent_construction && tracked.sent_construction==serial(&constructions) &&
        tracked.sent_dispatch==serial(&dispatches);
    if (ok) {
        out[0]=tracked.sampled.seq;
        out[1]=tracked.sampled.slot;
        out[2]=tracked.sampled.base;
    }
    release();
    return ok;
}
#endif
