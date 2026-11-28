#include "ap_clut.h"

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

extern void clut_orig_still_batch_entry(void *settings, void *result);
static uint32_t word_le(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}

#ifdef A9CLUT_NATIVE_SCALARS
/* The published AP-only profile borrows native scalars at mode entry. */
/* Only enter_rec_still_mode_proc owns this 0xd88-byte settings object.
 * Other modes call the original wrapper directly. Borrow eight scalar bytes
 * until its synchronous copy, without altering native style or lookup tables. */
__attribute__((retain)) void a9clut_enter_still_settings(void *settings, void *result) {
    static const int8_t lo[8] = {-9,-9,-9,0,-9,0,1,0}, hi[8] = {9,9,9,9,9,9,5,9};
    uint8_t *p = settings, saved[8];
    /* Base ST alone does not distinguish a native custom slot. Only borrow
     * scalars for the direct-ST input pair; pass other inputs through intact. */
    if (!p || !a9clut_source_is_direct_st(word_le(p+0xf0),word_le(p+0xf4))) goto unmodified;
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
    clut_orig_still_batch_entry(settings, result);
    for (unsigned i=first; i<8u; ++i) p[0x6a4+i] = saved[i];
    return;
unmodified:
    clut_orig_still_batch_entry(settings, result);
}
#else
/* Each ordinary entry owns a private native settings object for the whole
 * synchronous formatter call. Only that call can use the published key:
 * no reader follows a saved camera pointer. The look is frozen at entry,
 * and the slot is released before that stack address can be reused. */
struct still_send {
    uintptr_t owner;
    uint32_t power_session;
    a9clut_frame_look look;
};
static struct still_send still_sends[4];

static struct still_send *claim_still(const uint8_t *settings) {
    if (!settings || !a9clut_source_is_direct_st(word_le(settings+0xf0),
                                                 word_le(settings+0xf4))) return NULL;
    a9clut_ap_state *ap=a9clut_ap_get_state();
    uint32_t session=__atomic_load_n(&ap->cp_session,__ATOMIC_ACQUIRE);
    a9clut_frame_look look;
    if (!a9clut_ap_frame_look(&look)) return NULL;
    for (unsigned i=0;i<sizeof(still_sends)/sizeof(still_sends[0]);i++) {
        struct still_send *s=&still_sends[i];
        uintptr_t free_slot=0;
        if (!__atomic_compare_exchange_n(&s->owner,&free_slot,1,0,
                                         __ATOMIC_ACQ_REL,__ATOMIC_RELAXED)) continue;
        s->look=look;
        s->power_session=session;
        __atomic_store_n(&s->owner,(uintptr_t)settings,__ATOMIC_RELEASE);
        return s;
    }
    return NULL; /* No wait on this path. Native processing still runs. */
}

__attribute__((retain)) void a9clut_enter_still_settings(void *settings, void *result) {
    struct still_send *s=claim_still(settings);
    clut_orig_still_batch_entry(settings,result);
    if (s) __atomic_store_n(&s->owner,0,__ATOMIC_RELEASE);
}

/* Called only at the completed factory 0x4063 batch send. The sixth original
 * argument is zero; settings is the packer's X19. Return without changing
 * anything unless both the native object and its encoded bytes agree. */
int a9clut_apply_still_send(uint32_t queue, uint8_t *batch, size_t n, uint32_t api,
                           void *reply, size_t reply_len, const uint8_t *settings) {
    if (queue!=A9CLUT_IPC_MQ_ID || !batch || n!=0xa50u || api || reply || reply_len ||
        !settings || ((uintptr_t)settings&3u)) return 0;
    struct still_send *found=NULL;
    for (unsigned i=0;i<sizeof(still_sends)/sizeof(still_sends[0]);i++)
        if (__atomic_load_n(&still_sends[i].owner,__ATOMIC_ACQUIRE)==(uintptr_t)settings) {
            if (found) return 0;
            found=&still_sends[i];
        }
    if (!found || found->power_session!=__atomic_load_n(&a9clut_ap_get_state()->cp_session,
                                                        __ATOMIC_ACQUIRE)) return 0;
    if (batch[0]!=5 || batch[2]!=0x63 || batch[3]!=0x40 ||
        word_le(batch+4)!=word_le(settings) || word_le(batch+0x1c4)!=0u) return 0;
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
    return a9clut_project_look(batch,n,A9CLUT_STILL_BATCH,&found->look,
                               table ? A9CLUT_CONTRAST_TABLE : A9CLUT_CONTRAST_DIRECT,
                               word_le(settings+0xf0),word_le(settings+0xf4));
}
#endif
#endif

void a9clut_hook_power_resume(void) {
    /* No storage, private transport, or job scheduling in the stock startup
     * thread. An explicit menu operation initializes/resumes the library. */
}

void a9clut_hook_power_quiesce(void) {
    a9clut_ap_state *st = a9clut_ap_get_state();
    __atomic_add_fetch(&st->cp_session, 1u, __ATOMIC_ACQ_REL);
    if (!st->initialized) return;
    if (st->lib_ctx) p4_library_cancel(st->lib_ctx);
    __atomic_store_n(&st->cp_synced, 0u, __ATOMIC_RELEASE);
}
