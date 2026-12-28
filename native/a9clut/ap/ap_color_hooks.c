#include "ap_clut.h"
#include "live_style_tag.h"

/* ============================================================================
 * Sony A9M3 (4.00) AP Color Property & Power Lifecycle Hooks
 * - Preserve the original input objects for both native color packet builders.
 * - Power resume / quiesce: cleanly handles standby & mem-resume
 * ============================================================================ */

void a9clut_hook_leaf_402f(void *request, void *out_status) {
    /* The stock builder reads two 32-bit fields at request+4 and +8. */
    clut_orig_leaf_402f(request, out_status);
}

void a9clut_hook_capture_cmd(void *a0, void *a1) {
    /* A capture is not a safe point for a blocking upload or restore. */
    clut_orig_capture_cmd(a0, a1);
}

#ifndef A9CLUT_LIBRARY_ONLY
#include "photo_look_packet.h"
#include "cache_common.h"

extern uintptr_t clut_orig_still_batch_entry(void *settings, void *result);
static uint32_t word_le(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}

static int still_source_veto(uintptr_t outer, uintptr_t carrier) {
    enum { CARRIER = 0xf000, GATE = 0xf54c };
    /* Without consistent carriers, preserve native behavior. A valid
     * observation is only a call-time veto, not construction history. */
    if (!outer || !carrier || ((outer | carrier) & 7u) ||
        outer > UINTPTR_MAX - (GATE + sizeof(uint32_t) - 1u) ||
        carrier != outer + CARRIER) return 1;
    return *(const volatile uint32_t *)(outer + GATE) == 1u;
}

#ifdef A9CLUT_NATIVE_SCALARS
/* The published AP-only profile borrows native scalars at mode entry. */
/* Only enter_rec_still_mode_proc owns this 0xd88-byte settings object.
 * Other modes call the original wrapper directly. Borrow eight scalar bytes
 * until its synchronous copy, without altering native style or lookup tables. */
uintptr_t a9clut_enter_still_settings_from_source(void *settings, void *result,
                                                  uintptr_t outer, uintptr_t carrier) {
    static const int8_t lo[8] = {-9,-9,-9,0,-9,0,1,0}, hi[8] = {9,9,9,9,9,9,5,9};
    uint8_t *p = settings, saved[8];
    /* Base ST alone does not distinguish a native custom slot. Only borrow
     * scalars for the direct-ST input pair; pass other inputs through intact. */
    if (still_source_veto(outer, carrier) ||
        !p || !a9clut_source_is_direct_st(word_le(p+0xf0),word_le(p+0xf4))) goto unmodified;
    int16_t values[8];
    if (!a9clut_saved_still_values(values)) goto unmodified;
    int uses_table = word_le(p+0x728) == 1u && (p[0x82c] & 1u);
    uint32_t idx = uses_table ? word_le(p+0x830) : 0;
    if (uses_table && idx > 21u) goto unmodified;
    unsigned first = uses_table && idx < 6u ? 1u : 0u;
    for (unsigned i=first; i<8u; ++i) {
        int orig = lo[i] < 0 ? (int)(int8_t)p[0x6a4+i] : (int)p[0x6a4+i];
        if (values[i]<lo[i] || values[i]>hi[i] || orig<lo[i] || orig>hi[i]) goto unmodified;
    }
    for (unsigned i=first; i<8u; ++i) {
        saved[i] = p[0x6a4+i];
        p[0x6a4+i] = (uint8_t)values[i];
    }
    uintptr_t native = clut_orig_still_batch_entry(settings, result);
    for (unsigned i=first; i<8u; ++i) p[0x6a4+i] = saved[i];
    return native;
unmodified:
    return clut_orig_still_batch_entry(settings, result);
}
#else
/* Native ownership keeps one settings object private to its synchronous
 * formatter. Nested calls with the same address are vetoed until the outer
 * owner returns. Simultaneous, independently scheduled formatters sharing
 * one object are outside this contract: pointer and sequence cannot
 * distinguish them or keep the object's bytes stable. */
struct still_send {
    /* Low bit is a sticky veto. Keep the address until its owner's return. */
    uintptr_t owner;
    uint32_t source_sequence;
    uint32_t color_space;
    a9clut_frame_look look;
    a9clut_library_source library;
};
enum { STILL_VETO = 1u };
/* These are the two settings inputs of the factory 0x4044 encoder.
 * Selector 0 produces wire value 3 and can select different color tables. */
static int ordinary_space(const uint8_t *settings) {
    return word_le(settings+0x67c)==1u && word_le(settings+0x678)<=1u;
}
static struct still_send still_sends[4];
static uint32_t still_lock;

/* Serialize published field reads with slot reuse. The owning formatter
 * releases its slot atomically even if a read is in progress. */
static int try_still_lock(void) {
    uint32_t unlocked=0;
    return __atomic_compare_exchange_n(&still_lock,&unlocked,1,0,
                                       __ATOMIC_ACQUIRE,__ATOMIC_RELAXED);
}
static void unlock_still(void) {
    __atomic_store_n(&still_lock,0,__ATOMIC_RELEASE);
}
static uint32_t still_session(void) {
    return __atomic_load_n(&a9clut_ap_get_state()->cp_session,__ATOMIC_ACQUIRE);
}

static int veto_still(struct still_send *s, uintptr_t owner, uintptr_t settings) {
    if ((owner & ~(uintptr_t)STILL_VETO)!=settings) return 0;
    /* Also used when the short lock is busy. A failed CAS means the owner
     * returned or was already vetoed. Never wait or clear another slot. */
    if (!(owner & STILL_VETO))
        __atomic_compare_exchange_n(&s->owner,&owner,owner | STILL_VETO,0,
                                     __ATOMIC_ACQ_REL,__ATOMIC_RELAXED);
    return 1;
}

static struct still_send *claim_still(const uint8_t *settings, int source_veto) {
    uintptr_t key=(uintptr_t)settings;
    if (!key || (key&3u)) return NULL;
    if (!try_still_lock()) {
        /* Even a nested formatter that fails to register must not borrow
         * an already published identity after the short lock is released. */
        for (unsigned i=0;i<sizeof(still_sends)/sizeof(still_sends[0]);i++) {
            struct still_send *s=&still_sends[i];
            if (veto_still(s,__atomic_load_n(&s->owner,__ATOMIC_ACQUIRE),key)) break;
        }
        return NULL;
    }
    struct still_send *free_slot=NULL;
    for (unsigned i=0;i<sizeof(still_sends)/sizeof(still_sends[0]);i++) {
        struct still_send *s=&still_sends[i];
        uintptr_t owner=__atomic_load_n(&s->owner,__ATOMIC_ACQUIRE);
        if (veto_still(s,owner,key)) {
            free_slot=NULL;
            break;
        }
        if (!owner && !free_slot) free_slot=s;
    }
    if (free_slot && !source_veto && ordinary_space(settings) &&
        a9clut_source_is_direct_st(word_le(settings+0xf0),word_le(settings+0xf4)) &&
        a9clut_ap_frame_selection(&free_slot->look,&free_slot->library) && free_slot->look.session==still_session()) {
        free_slot->source_sequence=word_le(settings);
        free_slot->color_space=word_le(settings+0x678);
        __atomic_store_n(&free_slot->owner,key,__ATOMIC_RELEASE);
    } else {
        free_slot=NULL;
    }
    unlock_still();
    return free_slot; /* No wait on this path. Native processing still runs. */
}

uintptr_t a9clut_enter_still_settings_from_source(void *settings, void *result,
                                                  uintptr_t outer, uintptr_t carrier) {
    /* Still look for an existing owner on a vetoed nested call, so it
     * cannot borrow that owner's identity while it formats. */
    int veto = still_source_veto(outer, carrier);
    int direct_st = !veto && settings && !((uintptr_t)settings & 3u) &&
        ordinary_space(settings) &&
        a9clut_source_is_direct_st(word_le((const uint8_t *)settings + 0xf0),
                                   word_le((const uint8_t *)settings + 0xf4));
    struct still_send *s = claim_still(settings, veto);
    uintptr_t native = clut_orig_still_batch_entry(settings, result);
    if (s) {
        __atomic_store_n(&s->owner, 0, __ATOMIC_RELEASE);
        return native;
    }
    if (direct_st) a9clut_note_direct_st_ready();
    return native;
}

static int read_still(const uint8_t *settings, uint32_t source_sequence, a9clut_frame_look *out,
                      a9clut_library_source *library) {
    if (!settings || ((uintptr_t)settings&3u) || !try_still_lock()) return 0;
    int matched=0;
    for (unsigned i=0;i<sizeof(still_sends)/sizeof(still_sends[0]);i++) {
        const struct still_send *s=&still_sends[i];
        if (__atomic_load_n(&s->owner,__ATOMIC_ACQUIRE)!=(uintptr_t)settings) continue;
        if (s->source_sequence==source_sequence && s->look.session==still_session() &&
            word_le(settings)==source_sequence && ordinary_space(settings) &&
            word_le(settings+0x678)==s->color_space &&
            a9clut_source_is_direct_st(word_le(settings+0xf0),word_le(settings+0xf4)) &&
            __atomic_load_n(&s->owner,__ATOMIC_ACQUIRE)==(uintptr_t)settings) {
            cache_copy(out,&s->look,sizeof(*out));
            if (library) *library=s->library;
            matched=1;
        }
        break;
    }
    unlock_still();
    return matched;
}

static void describe_source(const a9clut_frame_look *look, uint32_t source_sequence,
                            a9clut_still_source_look *out) {
    out->generation=look->generation;
    out->source_sequence=source_sequence;
    out->direct_st=1u;
    out->bank=look->bank;
    out->strength=look->strength;
    cache_copy(out->content_sha256,look->content_sha256,sizeof(out->content_sha256));
}

static int still_selection(const void *settings, uint32_t source_sequence,
                           a9clut_still_source_look *out, a9clut_library_source *library) {
    a9clut_frame_look look;
    a9clut_library_source source;
    if (!out || !read_still(settings,source_sequence,&look,library ? &source : NULL) ||
        look.session!=still_session()) return 0;
    describe_source(&look,source_sequence,out);
    if (library) *library=source;
    return 1;
}
__attribute__((retain))
int a9clut_ap_still_identity(const void *settings, uint32_t source_sequence,
                             a9clut_still_source_look *out) {
    return still_selection(settings,source_sequence,out,NULL);
}
__attribute__((retain))
int a9clut_ap_still_selection(const void *settings, uint32_t source_sequence,
                              a9clut_still_selection *out) {
    return out && still_selection(settings,source_sequence,&out->table,&out->library);
}

/* Called only at the completed factory 0x4063 batch send. The sixth original
 * argument is zero; settings is the packer's X19. Return without changing
 * anything unless both the native object and its encoded bytes agree. */
int a9clut_apply_still_send(uint32_t queue, uint8_t *batch, size_t n, uint32_t api,
                           void *reply, size_t reply_len, const uint8_t *settings,
                           a9clut_still_selection *applied) {
    if (queue!=A9CLUT_IPC_MQ_ID || !batch || n!=0xa50u || api || reply || reply_len ||
        !settings || ((uintptr_t)settings&3u)) return 0;
    if (batch[0]!=5 || batch[2]!=0x63 || batch[3]!=0x40 ||
        word_le(batch+0x1c4)!=0u ||
        word_le(batch+0x220)!=0x40440005u || word_le(batch+0x224)!=0u ||
        batch[0x228]!=word_le(settings+0x678)) return 0;
    a9clut_frame_look look;
    a9clut_library_source library;
    uint32_t sequence=word_le(batch+4);
    if (!read_still(settings,sequence,&look,applied ? &library : NULL)) return 0;
    int uses_table=word_le(settings+0x728)==1u && (settings[0x82c]&1u);
    uint32_t idx=uses_table ? word_le(settings+0x830) : 0u;
    if (uses_table && idx>21u) return 0;
    static const uint16_t byte_at[8]={0x1d4,0x6e4,0x6f0,0x6fc,0x1e0,0x1ec,0x708,0x714};
    static const int8_t lo[8]={-9,-9,-9,0,-9,0,1,0}, hi[8]={9,9,9,9,9,9,5,9};
    int table=uses_table && idx<6u;
    for (unsigned i=0;i<8u;i++) {
        if (table && !i) {
            if (batch[byte_at[i]]!=settings[0x95c+2u*idx]) return 0;
            continue;
        }
        uint8_t raw=settings[0x6a4+i];
        int value=lo[i]<0 ? (int)(int8_t)raw : (int)raw;
        if (batch[byte_at[i]]!=raw || value<lo[i] || value>hi[i]) return 0;
    }
    if (look.session!=still_session()) return 0;
    if (!a9clut_project_look(batch,n,A9CLUT_STILL_BATCH,&look,
                             table ? A9CLUT_CONTRAST_TABLE : A9CLUT_CONTRAST_DIRECT,
                             word_le(settings+0xf0),word_le(settings+0xf4))) return 0;
    uint32_t serial_session=0;
    uint32_t serial=a9clut_ap_live_serial(&serial_session);
    if (serial && serial_session==look.session && batch[0x1c8]==0 &&
        !batch[0x1c9] && !batch[0x1ca] && !batch[0x1cb])
        live_tag_write(batch+0x1c9,serial);
    /* Describe the very copy used to format THIS batch, including when its
     * scalars equal native bytes. A later scope/global lookup can disagree.
     * Caller owns this result; it is not part of the stock transport. */
    if (applied) {
        describe_source(&look,sequence,&applied->table);
        applied->library=library;
    }
    return 1;
}
#endif
#endif

void a9clut_hook_power_resume(void) {
    /* No storage, transport or scheduling on the startup thread. Restore the
     * durable selection asynchronously after the first ordinary live dispatch. */
#ifdef A9OG_MOVIE_FRAMEWORK
    extern void a9og_ap_init(void);
    a9og_ap_init();
#endif
#if !defined(A9CLUT_LIBRARY_ONLY) && !defined(A9CLUT_NATIVE_SCALARS)
    a9clut_arm_saved_restore();
#endif
}

void a9clut_hook_power_on(void) {
    /* On A9M3 mem suspend/resume, Linux AP keeps RAM while CP cold-boots.
     * Ensure stale CP state from the prior session is invalidated even if
     * power-off bypassed PCM/sequence_power_off, then enqueue async restore
     * on the sequence manager (zero blocking I/O or IPC on this thread). */
#if !defined(A9CLUT_LIBRARY_ONLY) && !defined(A9CLUT_NATIVE_SCALARS)
    a9clut_ap_power_on_diag();
    if (a9clut_session_needs_quiesce()) {
        a9clut_hook_power_quiesce();
    }
    a9clut_hook_power_resume();
    a9clut_schedule_saved_restore();
#else
    a9clut_hook_power_resume();
#endif
}

void a9clut_hook_power_off(void) {
#if !defined(A9CLUT_LIBRARY_ONLY) && !defined(A9CLUT_NATIVE_SCALARS)
    a9clut_ap_power_off_diag();
#endif
    a9clut_hook_power_quiesce();
}

void a9clut_hook_power_quiesce(void) {
#ifdef A9OG_MOVIE_FRAMEWORK
    extern void a9og_ap_quiesce(void);
    a9og_ap_quiesce(); /* volatile RAM + libmpr seqlock reset; zero I/O or IPC */
#endif
#ifdef A9PHOTO_INLINE_RESEARCH
    extern void a9photo_send_owned_retire(void);
    a9photo_send_owned_retire(); /* no I/O, allocation, or cross-processor request */
#endif
#if !defined(A9CLUT_LIBRARY_ONLY) && !defined(A9CLUT_NATIVE_SCALARS)
    extern void a9clut_live_invalidate(void);
    a9clut_live_invalidate();
#endif
    a9clut_ap_state *st = a9clut_ap_get_state();
    __atomic_add_fetch(&st->cp_session, 1u, __ATOMIC_ACQ_REL);
    if (!st->initialized) return;
    if (st->lib_ctx) p4_library_cancel(st->lib_ctx);
    __atomic_store_n(&st->cp_synced, 0u, __ATOMIC_RELEASE);
}
