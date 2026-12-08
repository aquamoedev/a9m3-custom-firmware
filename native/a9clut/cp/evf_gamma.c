#include "cp_engine.h"
#include "look_gamma.h"
#include "cache_common.h"
#include "evf_runtime.h"

enum { SLOT0 = 0x02059ff0, ACTIVE = 0x0205bfac, DIRTY_RESULT = 0x020592b0,
       CFG_REFLECT = DIRTY_RESULT+0x30+6,
       STRIDE = 0xa94, READY = 0x120, META = 0x18,
       BLOCK = 0x1ac, WORK = 0x1b0, ORIGINAL = 1,
       PTRS = 0x0c, AFTER_PTRS = PTRS+8, Y = WORK+0x25c, DIV = WORK+0x22c,
       COPY_FIXED = 16, REBUILD_COMPLETE = 17, REBUILD_REJECTED = 18,
       COPY_REJECTED = 19 };

/* Track actual production writes independently of history labels, which
 * can be invalidated before the ordinary publisher switches banks. */
static uint32_t authored_banks;
int a9evf_has_authored(void) {
    return __atomic_load_n(&authored_banks, __ATOMIC_ACQUIRE) != 0;
}
static const uint8_t *slot(uint32_t i) {
    return (const uint8_t *)(uintptr_t)(SLOT0 + i*STRIDE);
}
static uint32_t native_byte(uintptr_t addr) {
    return *(const volatile uint8_t *)addr;
}
static int setting_effect_on(void) {
    return native_byte(CFG_REFLECT)==1u;
}
static int points_to(const uint8_t *w, const uint8_t *target) {
    return look_gamma_word(w+BLOCK+PTRS) == (uint32_t)(uintptr_t)(target+Y) &&
           look_gamma_word(w+BLOCK+PTRS+4) == (uint32_t)(uintptr_t)(target+DIV);
}
static int inline_matches(const uint8_t *a, const uint8_t *b) {
    return cache_equal(a+Y,b+Y,129u*4u) && cache_equal(a+DIV,b+DIV,12u*4u);
}
static int pair_equal(const a9evf_direct_pair *p, const uint8_t *w) {
    return cache_equal(p->block,w+BLOCK,sizeof(p->block)) &&
           cache_equal(p->meta,w+META,sizeof(p->meta));
}
static void read_pair(a9evf_direct_pair *p, const uint8_t *w) {
    cache_copy(p->block,w+BLOCK,sizeof(p->block));
    cache_copy(p->meta,w+META,sizeof(p->meta));
}
/* Ordinary cm=0 direct outputs observed at both factory record reads.
 * Row/column identify the record, not the user's Creative Look. */
static int ordinary_direct_source(const a9evf_direct_pair *p, const uint8_t *observed) {
    const uint8_t *work=p->block+(WORK-BLOCK);
    uint32_t row=look_gamma_word(work+0x10);
    if ((row!=0u && row!=10u) || work[0x18]!=6u || look_gamma_word(work+0x14)!=row ||
        look_gamma_word(p->meta)!=row || look_gamma_word(p->meta+4)!=6u ||
        look_gamma_word(p->meta+8)!=row) return 0;
    uint32_t addr=row==0u ? 0x0109eee4u : 0x0109fea4u;
    const uint8_t *table=(const uint8_t *)(uintptr_t)A9CLUT_CP_GAMMA_STOCK_TBL;
    return (uintptr_t)observed==addr &&
           look_gamma_word(table+4u*(row*A9CLUT_CP_GAMMA_COLS+6u))==addr;
}
static int same_pair(const a9evf_saved_slot *s, const uint8_t *w) {
    return w[READY]==1u && pair_equal(&s->pair,w);
}

/* The next writer must not trust an old label if two refreshes overlap.
 * In that case every subsequent request rebuilds until CP reset. No waits
 * on the display path and no attribution of an ambiguous slot write. */
static uint32_t claim(a9evf_history *h) {
    uint32_t old = __atomic_load_n(&h->epoch,__ATOMIC_ACQUIRE);
    if (!(old & 3u) && old < UINT32_MAX-3u &&
        __atomic_compare_exchange_n(&h->epoch,&old,old+1u,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))
        return old+1u;
    __atomic_store_n(&h->epoch,UINT32_MAX,__ATOMIC_RELEASE);
    return 0;
}

int a9evf_begin(uint32_t eligible, a9evf_job *out) {
    if (!out) return A9EVF_NATIVE;
    *out=(a9evf_job){0};
    if (eligible > 1u || !g_a9clut_cp.initialized) return A9EVF_NATIVE;
    uint32_t active=native_byte(ACTIVE), native_dirty=native_byte(DIRTY_RESULT);
    if (active>1u) return A9EVF_NATIVE;
    const uint8_t *src=slot(active), *dst=slot(active^1u);
    if (src[READY]!=1u) return A9EVF_NATIVE;
    int local=points_to(src,src);
    /* A pre-existing native copy may still refer to the next write target.
     * Only prime when copying leaves every currently addressed sample intact.
     * Never dereference a pointer from an unrecognized layout. */
    if (!local && (native_dirty==1u || !points_to(src,dst) || !inline_matches(src,dst)))
        return A9EVF_NATIVE;
    uint32_t owner = ORIGINAL;
    const uint8_t *recipe = 0;
    uint8_t deferred = 0;
    /* The native comparator has latched Gamma cfg+6 for this refresh.
     * Use its owner for both rebuild and reuse; OFF must miss a recipe slot. */
    if (eligible && setting_effect_on()) {
        uint32_t m = __atomic_load_n(&g_a9clut_cp.active_marker,__ATOMIC_ACQUIRE);
        if (a9clut_is_custom_marker(m)) {
            const a9clut_bank_payload *bp = a9clut_cp_bank_endpoint(a9clut_marker_to_bank(m));
            if (bp) {
                owner = m;
                recipe = bp->live_gamma;
                deferred = bp->deferred_strength;
            }
        }
    }
    a9evf_history *h = &g_a9clut_cp.evf;
    uint32_t epoch = claim(h), action = A9EVF_REBUILD;
    if (!local) {
        if (!epoch) return A9EVF_NATIVE;
        *out=(a9evf_job){epoch,active^1u,0,A9EVF_PRIME,0,0,0,0};
        return A9EVF_PRIME;
    }
    if (epoch && !deferred && native_dirty != 1u && h->slot[active].owner == owner &&
        same_pair(&h->slot[active],slot(active))) action = A9EVF_REUSE;
    *out = (a9evf_job){epoch,active^1u,owner,action,0,recipe,0,0};
    return (int)action;
}

int a9evf_after_copy(a9evf_job *j) {
    if (!j || j->dst>1u || !j->epoch || j->seen ||
        (j->decision!=A9EVF_REUSE && j->decision!=A9EVF_PRIME)) return 0;
    a9evf_history *h=&g_a9clut_cp.evf;
    if (__atomic_load_n(&h->epoch,__ATOMIC_ACQUIRE)!=j->epoch ||
        native_byte(ACTIVE)!=(j->dst^1u)) return 0;
    const uint8_t *src=slot(j->dst^1u), *dst=slot(j->dst);
    if (src[READY]!=1u || !cache_equal(src+BLOCK,dst+BLOCK,A9EVF_BLOCK_BYTES) ||
        !cache_equal(src+META,dst+META,A9EVF_META_BYTES)) return 0;
    int veto=j->recipe && !setting_effect_on();
    if (j->decision==A9EVF_PRIME) {
        if (!points_to(src,dst)) return 0; /* Native copy already has local pointers. */
    } else {
        const a9evf_saved_slot *s=&h->slot[j->dst^1u];
        if (s->owner!=j->owner || !points_to(src,src) || !same_pair(s,src)) return 0;
        uint32_t refs[2]={(uint32_t)(uintptr_t)(dst+Y),(uint32_t)(uintptr_t)(dst+DIV)};
        if (native_byte(ACTIVE)!=(j->dst^1u)) return 0;
        cache_copy((void *)(uintptr_t)(dst+BLOCK+PTRS),refs,sizeof(refs));
        __atomic_thread_fence(__ATOMIC_RELEASE);
    }
    /* Keep the native copy's pointers safe even if it copied a recipe just
     * before OFF. The copy has already written its samples; discard its label. */
    j->seen=veto ? COPY_REJECTED : COPY_FIXED;
    return !veto;
}

void a9evf_observe(a9evf_job *j, const void *work, uint32_t event,
                   const uint8_t *first, const uint8_t *second) {
    if (!j || j->dst > 1u || j->decision != A9EVF_REBUILD ||
        work!=slot(j->dst)+WORK || j->seen==REBUILD_REJECTED ||
        j->seen==REBUILD_COMPLETE) return;
    if (event<A9EVF_MAIN || event>A9EVF_MAIN_METADATA || !first ||
        native_byte(ACTIVE)!=(j->dst^1u) || j->seen!=event-1u ||
        (event!=A9EVF_MAIN && first!=j->original) ||
        (event==A9EVF_SOURCES && second!=j->original)) {
        j->seen=UINT32_MAX;
        return;
    }
    if (event==A9EVF_MAIN) j->original=first;
    j->seen=event;
}

/* Keep the per-refresh record off the factory and fully materialized paths'
 * stack. Only the validated inactive-bank projection uses this buffer. */
static __attribute__((noinline)) int deferred_candidate(a9evf_direct_pair *out,
        const a9evf_direct_pair *factory, const a9evf_job *j,
        const a9clut_bank_payload *bank, uint32_t work, a9evf_runtime_authorize authorize) {
    uint8_t mixed[A9CLUT_CP_GAMMA_REC_BYTES];
    return a9clut_mix_live_gamma_record(mixed, j->original, bank->live_gamma, bank->strength) &&
           authorize(j->owner, j->ticket) && setting_effect_on() &&
           __atomic_load_n(&g_a9clut_cp.evf.epoch,__ATOMIC_ACQUIRE)==j->epoch &&
           native_byte(ACTIVE)==(j->dst^1u) &&
           a9evf_direct_candidate(out, factory, j->original, mixed,
               A9EVF_DIRECT_RECORD_BYTES, work, A9EVF_DIRECT_REQUIRED);
}

static int recipe_candidate(a9evf_direct_pair *out, const a9evf_direct_pair *factory,
                            const a9evf_job *j, uint32_t work, a9evf_runtime_authorize authorize) {
    if (!a9clut_is_custom_marker(j->owner)) return 0;
    const a9clut_bank_payload *bank = a9clut_cp_bank_endpoint(a9clut_marker_to_bank(j->owner));
    if (!bank || j->recipe != bank->live_gamma) return 0;
    if (bank->deferred_strength && bank->strength != 100u)
        return authorize && deferred_candidate(out, factory, j, bank, work, authorize);
    return a9evf_direct_candidate(out, factory, j->original, j->recipe,
               A9EVF_DIRECT_RECORD_BYTES, work, A9EVF_DIRECT_REQUIRED);
}

int a9evf_after_rebuild_checked(a9evf_job *j, a9evf_runtime_authorize authorize) {
    if (!j || !j->epoch || j->dst>1u || j->decision!=A9EVF_REBUILD ||
        j->seen==REBUILD_COMPLETE || j->seen==REBUILD_REJECTED) return 0;
    uint32_t seen=j->seen;
    j->seen=REBUILD_REJECTED; /* This factory return can be consumed only once. */
    a9evf_history *h=&g_a9clut_cp.evf;
    const uint8_t *w=slot(j->dst), *active=slot(j->dst^1u);
    if (__atomic_load_n(&h->epoch,__ATOMIC_ACQUIRE)!=j->epoch ||
        native_byte(ACTIVE)!=(j->dst^1u) || !points_to(active,active) || !points_to(w,w)) return 0;
    if (authorize)
        __atomic_fetch_and(&authored_banks, ~(1u << j->dst), __ATOMIC_RELEASE);
    a9evf_saved_slot *s=&h->slot[j->dst];
    s->owner=0;
    read_pair(&h->factory,w);
    if (j->recipe) {
        if (seen!=A9EVF_MAIN_METADATA || !setting_effect_on() ||
            !ordinary_direct_source(&h->factory,j->original) ||
            (authorize && !authorize(j->owner, j->ticket)) ||
            !recipe_candidate(&s->pair,&h->factory,j,(uint32_t)(uintptr_t)(w+WORK),authorize)) {
            if (authorize && __atomic_load_n(&h->epoch,__ATOMIC_ACQUIRE)==j->epoch)
                cache_copy(&s->pair,&h->factory,sizeof(s->pair));
            return 0;
        }
        if ((authorize && !authorize(j->owner, j->ticket)) ||
            __atomic_load_n(&h->epoch,__ATOMIC_ACQUIRE)!=j->epoch ||
            native_byte(ACTIVE)!=(j->dst^1u) || !points_to(active,active) ||
            !pair_equal(&h->factory,w) || !setting_effect_on()) {
            if (authorize && __atomic_load_n(&h->epoch,__ATOMIC_ACQUIRE)==j->epoch)
                cache_copy(&s->pair,&h->factory,sizeof(s->pair));
            return 0;
        }
        if (authorize)
            __atomic_fetch_or(&authored_banks, 1u << j->dst, __ATOMIC_RELEASE);
        cache_copy((void *)(uintptr_t)(w+BLOCK),s->pair.block,sizeof(s->pair.block));
        cache_copy((void *)(uintptr_t)(w+META),s->pair.meta,sizeof(s->pair.meta));
        __atomic_thread_fence(__ATOMIC_RELEASE);
    } else {
        cache_copy(&s->pair,&h->factory,sizeof(s->pair));
    }
    j->seen=REBUILD_COMPLETE;
    return 1;
}

int a9evf_after_rebuild(a9evf_job *j) {
    return a9evf_after_rebuild_checked(j, 0);
}

static int finish(const a9evf_job *j, uint32_t completed, int ready_required,
                  a9evf_runtime_authorize authorize) {
    if (!j || j->dst > 1u || !j->epoch || (j->epoch & 3u) != 1u) return 0;
    a9evf_history *h=&g_a9clut_cp.evf;
    uint32_t expected=j->epoch;
    if (!__atomic_compare_exchange_n(&h->epoch,&expected,j->epoch+1u,0,
                                     __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) return 0;
    a9evf_saved_slot *s=&h->slot[j->dst];
    const uint8_t *w=slot(j->dst);
    int ok=completed==1u && native_byte(ACTIVE)==(j->dst^1u) &&
        (!ready_required || w[READY]==1u) && points_to(w,w);
    if (j->decision==A9EVF_REUSE) {
        const a9evf_saved_slot *src=&h->slot[j->dst^1u];
        ok=ok && j->seen==COPY_FIXED && src->owner==j->owner &&
           cache_equal(src->pair.block,w+BLOCK,PTRS) &&
           cache_equal(src->pair.block+AFTER_PTRS,w+BLOCK+AFTER_PTRS,A9EVF_BLOCK_BYTES-AFTER_PTRS) &&
           cache_equal(src->pair.meta,w+META,A9EVF_META_BYTES);
    } else if (j->decision==A9EVF_PRIME) {
        ok=0; /* Unknown producer: request a qualified rebuild on the next refresh. */
    } else {
        ok=ok && j->decision==A9EVF_REBUILD && j->seen==REBUILD_COMPLETE && pair_equal(&s->pair,w);
    }
    if (j->recipe && (!ok || (authorize && !authorize(j->owner, j->ticket)) ||
        !setting_effect_on() || native_byte(ACTIVE)!=(j->dst^1u) || !points_to(w,w))) {
        /* Only roll back the pair this same invocation actually installed.
         * Keep a foreign writer's bytes and never write through a live alias. */
        if (authorize && j->decision==A9EVF_REBUILD && j->seen==REBUILD_COMPLETE &&
            __atomic_load_n(&h->epoch,__ATOMIC_ACQUIRE)==j->epoch+1u &&
            native_byte(ACTIVE)==(j->dst^1u) && points_to(slot(j->dst^1u),slot(j->dst^1u)) &&
            points_to(w,w) && pair_equal(&s->pair,w)) {
            cache_copy((void *)(uintptr_t)(w+BLOCK),h->factory.block,sizeof(h->factory.block));
            cache_copy((void *)(uintptr_t)(w+META),h->factory.meta,sizeof(h->factory.meta));
            cache_copy(&s->pair,&h->factory,sizeof(s->pair));
            __atomic_thread_fence(__ATOMIC_RELEASE);
            __atomic_fetch_and(&authored_banks, ~(1u << j->dst), __ATOMIC_RELEASE);
        }
        ok=0;
    }
    s->owner=ok ? j->owner : 0;
    if (ok && j->decision==A9EVF_REUSE) read_pair(&s->pair,w);
    expected=j->epoch+1u;
    return __atomic_compare_exchange_n(&h->epoch,&expected,j->epoch+3u,0,
                                       __ATOMIC_RELEASE,__ATOMIC_RELAXED) && ok;
}

int a9evf_finish(const a9evf_job *j, uint32_t completed) {
    return finish(j, completed, 1, 0);
}

/* Production entry commits only the cache label. The next stock
 * instructions still write ready and the separate publisher owns ACTIVE. */
int a9evf_finish_before_ready(const a9evf_job *j, uint32_t completed,
                             a9evf_runtime_authorize authorize) {
    return finish(j, completed, 0, authorize);
}
