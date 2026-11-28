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
