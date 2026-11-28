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

/* Only enter_rec_still_mode_proc owns this 0xd88-byte settings object.
 * Other modes call the original wrapper directly. Borrow eight scalar bytes
 * until its synchronous copy, without altering native style or lookup tables. */
__attribute__((retain)) void a9clut_enter_still_settings(void *settings, void *result) {
    static const int8_t lo[8] = {-9,-9,-9,0,-9,0,1,0}, hi[8] = {9,9,9,9,9,9,5,9};
    uint8_t *p = settings, saved[8];
    /* Base ST alone does not distinguish a native custom slot. Only borrow
     * scalars for the direct-ST input pair; pass other inputs through intact. */
    if (!p || !a9clut_source_is_direct_st(word_le(p+0xf0),word_le(p+0xf4))) goto unmodified;
#ifdef A9CLUT_NATIVE_SCALARS
    int16_t values[8];
    if (!a9clut_saved_still_values(values)) goto unmodified;
#else
    a9clut_frame_look look;
    if (!a9clut_ap_frame_look(&look)) goto unmodified;
    const int16_t *values = look.values;
#endif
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
