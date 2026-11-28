#include "cp_engine.h"
#include "look_gamma.h"
#include "cache_common.h"

enum { SLOT0 = 0x02059ff0, ACTIVE = 0x0205bfac, DIRTY_RESULT = 0x020592b0,
       STRIDE = 0xa94, READY = 0x120, META = 0x18,
       BLOCK = 0x1ac, WORK = 0x1b0, ORIGINAL = 1,
       PTRS = 0x0c, AFTER_PTRS = PTRS+8, Y = WORK+0x25c, DIV = WORK+0x22c,
       COPY_FIXED = 4 };
static const uint8_t *slot(uint32_t i) {
    return (const uint8_t *)(uintptr_t)(SLOT0 + i*STRIDE);
}
static uint32_t native_byte(uintptr_t addr) {
    return *(const volatile uint8_t *)addr;
}
static int points_to(const uint8_t *w, const uint8_t *target) {
    return look_gamma_word(w+BLOCK+PTRS) == (uint32_t)(uintptr_t)(target+Y) &&
           look_gamma_word(w+BLOCK+PTRS+4) == (uint32_t)(uintptr_t)(target+DIV);
}
static int inline_matches(const uint8_t *a, const uint8_t *b) {
    return cache_equal(a+Y,b+Y,129u*4u) && cache_equal(a+DIV,b+DIV,12u*4u);
}
static int same_pair(const a9evf_saved_slot *s, const uint8_t *w) {
    return w[READY] == 1 && cache_equal(s->block,w+BLOCK,sizeof(s->block)) &&
           cache_equal(s->meta,w+META,sizeof(s->meta));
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
    if (eligible) {
        uint32_t m = __atomic_load_n(&g_a9clut_cp.active_marker,__ATOMIC_ACQUIRE);
        if (a9clut_is_custom_marker(m)) {
            const a9clut_bank_payload *bp = g_a9clut_cp.bank_pool[a9clut_marker_to_bank(m)];
            if (bp) { owner = m; recipe = bp->live_gamma; }
        }
    }
    a9evf_history *h = &g_a9clut_cp.evf;
    uint32_t epoch = claim(h), action = A9EVF_REBUILD;
    if (!local) {
        if (!epoch) return A9EVF_NATIVE;
        *out=(a9evf_job){epoch,active^1u,0,A9EVF_PRIME,0,0,0};
        return A9EVF_PRIME;
    }
    if (epoch && native_dirty != 1u && h->slot[active].owner == owner &&
        same_pair(&h->slot[active],slot(active))) action = A9EVF_REUSE;
    *out = (a9evf_job){epoch,active^1u,owner,action,0,recipe,0};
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
    j->seen=COPY_FIXED;
    return 1;
}

const uint8_t *a9evf_record(a9evf_job *j, const void *work, const uint8_t *original,
                           uint32_t phase, uint32_t direct) {
    if (!j || j->dst > 1u || j->decision != A9EVF_REBUILD ||
        work != slot(j->dst)+WORK || native_byte(ACTIVE)!=(j->dst^1u)) return original;
    if (phase != A9EVF_MAIN && phase != A9EVF_MAIN_METADATA) return original;
    if (!original || (j->recipe && direct != 1u) ||
        (phase == A9EVF_MAIN ? j->seen != 0u : j->seen != 1u || j->original != original)) {
        j->seen = UINT32_MAX;
        return original;
    }
    j->seen |= phase;
    j->original = original;
    return j->recipe ? j->recipe : original;
}

/* Observe the final native workspace, including any post-lookup override.
 * Identical Y with different segment divisions is a different function. */
static int matches_curve(const uint8_t *work, const uint8_t *rec) {
    const uint8_t *div = rec+516;
    if (!cache_equal(work+0x25c,rec,516) || !look_gamma_grid_valid(div) ||
        look_gamma_word(work+0x28) != 0u) return 0;
    unsigned i=0, x=0;
    for (unsigned seg=0; seg<12; ++seg) {
        if (look_gamma_word(work+0x22c+4u*seg) != div[seg]) return 0;
        unsigned count=1u<<div[seg], step=look_gamma_widths[seg]>>div[seg];
        for (unsigned k=0; k<count; ++k) {
            x+=step;
            if (look_gamma_word(work+0x28+4u*(++i)) != (x<65535u ? x : 65535u)) return 0;
        }
    }
    return 1;
}

int a9evf_finish(const a9evf_job *j, uint32_t completed) {
    if (!j || j->dst > 1u || !j->epoch || (j->epoch & 3u) != 1u) return 0;
    a9evf_history *h=&g_a9clut_cp.evf;
    uint32_t expected=j->epoch;
    if (!__atomic_compare_exchange_n(&h->epoch,&expected,j->epoch+1u,0,
                                     __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) return 0;
    a9evf_saved_slot *s=&h->slot[j->dst];
    const uint8_t *w=slot(j->dst);
    int ok=completed==1u && native_byte(ACTIVE)==(j->dst^1u) && w[READY]==1u && points_to(w,w);
    if (j->decision==A9EVF_REUSE) {
        const a9evf_saved_slot *src=&h->slot[j->dst^1u];
        ok=ok && j->seen==COPY_FIXED && src->owner==j->owner &&
           cache_equal(src->block,w+BLOCK,PTRS) &&
           cache_equal(src->block+AFTER_PTRS,w+BLOCK+AFTER_PTRS,A9EVF_BLOCK_BYTES-AFTER_PTRS) &&
           cache_equal(src->meta,w+META,A9EVF_META_BYTES);
    } else if (j->decision==A9EVF_PRIME) {
        ok=0; /* Unknown producer: request a qualified rebuild on the next refresh. */
    } else {
        ok=ok && j->decision==A9EVF_REBUILD && j->seen==3u &&
           (!j->recipe || matches_curve(w+WORK,j->recipe));
    }
    s->owner=ok ? j->owner : 0;
    if (ok) {
        cache_copy(s->block,w+BLOCK,sizeof(s->block));
        cache_copy(s->meta,w+META,sizeof(s->meta));
    }
    expected=j->epoch+1u;
    return __atomic_compare_exchange_n(&h->epoch,&expected,j->epoch+3u,0,
                                       __ATOMIC_RELEASE,__ATOMIC_RELAXED) && ok;
}
